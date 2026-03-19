// toe_tc.c
// eBPF tc programs to translate between TOE header frames and L2 simple frames.
// 8-way LB version.
// - Verifier-friendly payload move (especially container->fpga backward copy)
// - Avoid .rodata.cst* by not using global const arrays/tables

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include <linux/if_ether.h>
#include <linux/pkt_cls.h>

char LICENSE[] SEC("license") = "GPL";

// Dummy defaults; override via map at runtime if needed.
#define CONTAINER_IP_HOST 0xC0A80B0C /* 192.168.11.12 (host order) */
#define ETH_P_SIMPLE      0x88B5     /* private ethertype */

#define NUM_CONTAINERS 8

// Default ifindex fallbacks (override via ifindex_map).
// NOTE: ここはダミー。環境に合わせて修正するか、起動後に map を更新してください。
#define DEFAULT_IFINDEX_TO_CONTAINER0 57
#define DEFAULT_IFINDEX_TO_CONTAINER1 59
#define DEFAULT_IFINDEX_TO_CONTAINER2 61
#define DEFAULT_IFINDEX_TO_CONTAINER3 63
#define DEFAULT_IFINDEX_TO_CONTAINER4 65
#define DEFAULT_IFINDEX_TO_CONTAINER5 67
#define DEFAULT_IFINDEX_TO_CONTAINER6 69
#define DEFAULT_IFINDEX_TO_CONTAINER7 71

#define DEFAULT_IFINDEX_TO_FPGA       40

// ifindex_map keys:
//   0..7 : host-side veth ifindex for container i (redirect_peer target)
//   8    : FPGA NIC ifindex (redirect target)
#define IFINDEX_KEY_CONTAINER_BASE 0
#define IFINDEX_KEY_FPGA          8

struct toe_512_header {
    __u16 destCoreNum;
    __u16 appNotification_length;
    __u32 appNotification_ipAddress;
    __u16 appNotification_dstPort;
    __u16 sessionID;
    __u16 ctrl_mode;
    __s16 result_state;
    __s16 result_value;
    __s16 app_id;
    __u32 verify_pkt;
    __u32 dummy1;
    __u32 dummy2;
    __u32 dummy3;
    __u32 dummy4;
    __u32 dummy5;
    __u32 dummy6;
    __u16 pf_id;
    __u16 pf_id_verify;
    __u32 dummy7;
    __u32 dummy8;
    __u32 dummy9;
} __attribute__((packed));

_Static_assert(sizeof(struct toe_512_header) == 64, "toe_512_header must be 64 bytes");

struct simple_proto {
    __u16 session_id;
    __u16 ctrl_mode;
} __attribute__((packed));

// ifindex_map (pinned)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, __u32);
    __type(value, __u32);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} ifindex_map SEC(".maps");

static __always_inline __u32 *lookup_ifindex(__u32 key)
{
    return bpf_map_lookup_elem(&ifindex_map, &key);
}

static __always_inline __u32 get_ifindex_or_default(__u32 key, __u32 defval)
{
    __u32 *idx = lookup_ifindex(key);
    return idx ? *idx : defval;
}

static __always_inline __u8 pick_container_idx(__u16 session)
{
    // LB: sessionID lower 3 bits -> 0..7
    return (__u8)(session & 0x7);
}

static __always_inline __u32 default_container_ifindex(__u8 idx)
{
    switch (idx) {
    case 0: return DEFAULT_IFINDEX_TO_CONTAINER0;
    case 1: return DEFAULT_IFINDEX_TO_CONTAINER1;
    case 2: return DEFAULT_IFINDEX_TO_CONTAINER2;
    case 3: return DEFAULT_IFINDEX_TO_CONTAINER3;
    case 4: return DEFAULT_IFINDEX_TO_CONTAINER4;
    case 5: return DEFAULT_IFINDEX_TO_CONTAINER5;
    case 6: return DEFAULT_IFINDEX_TO_CONTAINER6;
    default: return DEFAULT_IFINDEX_TO_CONTAINER7;
    }
}

static __always_inline __u32 pick_container_ifindex(__u16 session)
{
    __u8 idx = pick_container_idx(session);
    __u32 key = (__u32)(IFINDEX_KEY_CONTAINER_BASE + idx);
    return get_ifindex_or_default(key, default_container_ifindex(idx));
}

// Avoid global const arrays: write MAC bytes directly.
static __always_inline void set_host_mac(__u8 *dst)
{
    // 00:0a:35:93:d8:23
    dst[0] = 0x00; dst[1] = 0x0a; dst[2] = 0x35;
    dst[3] = 0xe8; dst[4] = 0x19; dst[5] = 0x0b;
}

static __always_inline void set_container_mac(__u8 *dst, __u8 idx)
{
    // EDIT THESE to match your real container MACs
    switch (idx) {
    case 0: // 46:7c:9e:a4:7c:6e
        dst[0]=0x46; dst[1]=0x7c; dst[2]=0x9e; dst[3]=0xa4; dst[4]=0x7c; dst[5]=0x6e;
        break;
    case 1: // ba:24:da:c6:57:b3
        dst[0]=0xba; dst[1]=0x24; dst[2]=0xda; dst[3]=0xc6; dst[4]=0x57; dst[5]=0xb3;
        break;
    case 2: // placeholder
        dst[0]=0xc2; dst[1]=0x0d; dst[2]=0x6d; dst[3]=0x64; dst[4]=0xac; dst[5]=0x42;
        break;
    case 3: // placeholder
        dst[0]=0x96; dst[1]=0x0b; dst[2]=0x04; dst[3]=0xb4; dst[4]=0xdf; dst[5]=0x19;
        break;
    case 4: // placeholder
        dst[0]=0x1e; dst[1]=0xd9; dst[2]=0x4d; dst[3]=0x85; dst[4]=0x19; dst[5]=0xac;
        break;
    case 5: // placeholder
        dst[0]=0xe6; dst[1]=0x07; dst[2]=0x56; dst[3]=0xec; dst[4]=0xf0; dst[5]=0x61;
        break;
    case 6: // placeholder
        dst[0]=0x82; dst[1]=0x86; dst[2]=0x98; dst[3]=0xaa; dst[4]=0x38; dst[5]=0xd3;
        break;
    default: // 7 placeholder
        dst[0]=0xae; dst[1]=0x61; dst[2]=0x5a; dst[3]=0x50; dst[4]=0x05; dst[5]=0x5f;
        break;
    }
}

// ===================== FPGA -> Container =====================
// Replace TOE header with Eth + simple_proto and redirect to container (peer).
SEC("tc_fpga_to_container")
int prog_fpga_to_container(struct __sk_buff *skb)
{
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct toe_512_header *toe = data;
    if ((void *)(toe + 1) > data_end)
        return TC_ACT_PIPE;

    __u32 payload_len = toe->appNotification_length;
    __u32 max_payload = (__u32)((char *)data_end - (char *)(toe + 1));
    if (payload_len > max_payload)
        return TC_ACT_PIPE;

    __u16 session   = toe->sessionID;
    __u16 ctrl_mode = toe->ctrl_mode;

    // keep your drop policy
    if (ctrl_mode == 5 || ctrl_mode == 6)
        return TC_ACT_SHOT;

    const __u32 hdr_in  = (__u32)sizeof(struct toe_512_header);
    const __u32 hdr_out = (__u32)ETH_HLEN + (__u32)sizeof(struct simple_proto);

    // Copy payload from old offset hdr_in to new offset hdr_out, then shrink tail.
#define TC_CHUNK 64
#define TC_MAX_CHUNKS 24
    __u8 buf[TC_CHUNK];
    int copy_err = 0;

#pragma clang loop unroll(full)
    for (int i = 0; i < TC_MAX_CHUNKS; i++) {
        __u32 off = (__u32)i * (__u32)TC_CHUNK;
        if (off < payload_len) {
            __u32 clen_u = payload_len - off;
            if (clen_u > (__u32)TC_CHUNK)
                clen_u = (__u32)TC_CHUNK; // 1..64
            int clen = (int)clen_u;

            if (bpf_skb_load_bytes(skb, (int)(hdr_in + off), buf, clen) < 0) {
                copy_err = 1;
            }
            if (bpf_skb_store_bytes(skb, (int)(hdr_out + off), buf, clen, 0) < 0) {
                copy_err = 1;
            }
        }
    }
#undef TC_CHUNK
#undef TC_MAX_CHUNKS

    if (copy_err)
        return TC_ACT_SHOT;

    if (bpf_skb_change_tail(skb, (int)(hdr_out + payload_len), 0))
        return TC_ACT_SHOT;

    data     = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    struct simple_proto *proto = (void *)(eth + 1);
    if ((void *)(proto + 1) > data_end)
        return TC_ACT_PIPE;

    __u8 idx = pick_container_idx(session);
    set_container_mac(eth->h_dest, idx);
    set_host_mac(eth->h_source);
    eth->h_proto = bpf_htons(ETH_P_SIMPLE);

    proto->session_id = session;
    proto->ctrl_mode  = ctrl_mode;

    return bpf_redirect_peer(pick_container_ifindex(session), 0);
}

// ===================== Container -> FPGA =====================
// Strip Eth + proto, prepend TOE header, redirect to FPGA NIC.
SEC("tc_container_to_fpga")
int prog_container_to_fpga(struct __sk_buff *skb)
{
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_PIPE;

    if (bpf_ntohs(eth->h_proto) != ETH_P_SIMPLE)
        return TC_ACT_PIPE;

    const int hdr_in  = (int)ETH_HLEN + (int)sizeof(struct simple_proto);
    const int hdr_out = (int)sizeof(struct toe_512_header);

    // Ensure eth + proto linear
    if (bpf_skb_pull_data(skb, hdr_in))
        return TC_ACT_PIPE;

    data     = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;

    eth = data;
    struct simple_proto *proto = (void *)(eth + 1);
    if ((void *)(proto + 1) > data_end)
        return TC_ACT_PIPE;

    __u16 session   = proto->session_id;
    __u16 ctrl_mode = proto->ctrl_mode;

    __u32 payload_len = (__u32)((char *)data_end - (char *)(proto + 1));
    if (payload_len > 0xffff || payload_len > 1500)
        return TC_ACT_PIPE;

    // Ensure full linear data before moving
    if (bpf_skb_pull_data(skb, hdr_in + (int)payload_len))
        return TC_ACT_PIPE;

    // Extend tail to hold bigger header
    if (bpf_skb_change_tail(skb, hdr_out + (int)payload_len, 0))
        return TC_ACT_SHOT;

    // Verifier-friendly backward copy: SAME SHAPE as your working 2-container code
#define TC_CHUNK 64
#define TC_MAX_CHUNKS 24
    __u8 buf[TC_CHUNK];

    __u32 full_chunks = payload_len / (__u32)TC_CHUNK; // 0..23 (for <=1500)
    __u32 tail        = payload_len % (__u32)TC_CHUNK; // 0..63
    __s32 pos         = (__s32)payload_len;            // 0..1500

#pragma clang loop unroll(full)
    for (int i = 0; i < TC_MAX_CHUNKS; i++) {
        if ((__u32)i >= full_chunks)
            break;

        pos -= TC_CHUNK; // pos stays >= 0 because i < full_chunks

        if (bpf_skb_load_bytes(skb, hdr_in + pos, buf, TC_CHUNK) < 0)
            return TC_ACT_SHOT;
        if (bpf_skb_store_bytes(skb, hdr_out + pos, buf, TC_CHUNK, 0) < 0)
            return TC_ACT_SHOT;
    }

    if (tail) {
        pos -= (__s32)tail; // stays >= 0 because tail <= payload_len
        if (bpf_skb_load_bytes(skb, hdr_in + pos, buf, (int)tail) < 0)
            return TC_ACT_SHOT;
        if (bpf_skb_store_bytes(skb, hdr_out + pos, buf, (int)tail, 0) < 0)
            return TC_ACT_SHOT;
    }
#undef TC_CHUNK
#undef TC_MAX_CHUNKS

    data     = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;

    struct toe_512_header *toe = data;
    if ((void *)(toe + 1) > data_end)
        return TC_ACT_SHOT;

    toe->destCoreNum = 0xfffe;
    toe->appNotification_length = (__u16)payload_len;
    toe->appNotification_ipAddress = CONTAINER_IP_HOST;
    toe->appNotification_dstPort = 0;
    toe->sessionID = session;
    toe->ctrl_mode = ctrl_mode;
    toe->result_state = 0x1;
    toe->result_value = 0;
    toe->app_id = 0;
    toe->verify_pkt = 0xdeadbeef;

    toe->dummy1 = toe->dummy2 = toe->dummy3 = toe->dummy4 = 0;
    toe->dummy5 = toe->dummy6 = 0;
    toe->dummy7 = toe->dummy8 = toe->dummy9 = 0;

    toe->pf_id = 0;
    toe->pf_id_verify = 0;

    __u32 fpga_if = get_ifindex_or_default(IFINDEX_KEY_FPGA, DEFAULT_IFINDEX_TO_FPGA);
    return bpf_redirect(fpga_if, 0);
}

