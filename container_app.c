// Optimized AF_PACKET echo app with PACKET_FANOUT_CPU and CPU affinity.
// - Uses TPACKET_V2 RX_RING
// - Uses PACKET_FANOUT_CPU to pin flows to CPU-local worker
// - Uses PACKET_QDISC_BYPASS to reduce TX qdisc overhead
// - Optionally pins each worker thread to a CPU

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <pthread.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define ETH_P_SIMPLE 0x88B5 /* custom ethertype */

struct simple_proto {
    uint16_t session_id;
    uint16_t ctrl_mode;
} __attribute__((packed));

static volatile int stop_flag;

static void handle_sigint(int signo)
{
    (void)signo;
    stop_flag = 1;
}

static int bind_socket(const char *ifname, int *out_ifindex)
{
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        perror("socket(AF_PACKET)");
        return -1;
    }

    int ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        perror("if_nametoindex");
        close(sock);
        return -1;
    }

    struct sockaddr_ll sll = {
        .sll_family   = AF_PACKET,
        .sll_protocol = htons(ETH_P_ALL),
        .sll_ifindex  = ifindex,
    };
    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind(AF_PACKET)");
        close(sock);
        return -1;
    }

    *out_ifindex = ifindex;
    return sock;
}

static int enable_promisc(int sock, int ifindex)
{
    struct packet_mreq mreq = {
        .mr_ifindex = ifindex,
        .mr_type    = PACKET_MR_PROMISC,
    };
    if (setsockopt(sock, SOL_PACKET, PACKET_ADD_MEMBERSHIP,
                   &mreq, sizeof(mreq)) < 0) {
        perror("PACKET_MR_PROMISC");
        return -1;
    }
    return 0;
}

/* Optional: bypass qdisc for TX to reduce overhead */
static void enable_qdisc_bypass(int sock)
{
    int one = 1;
    if (setsockopt(sock, SOL_PACKET, PACKET_QDISC_BYPASS,
                   &one, sizeof(one)) < 0) {
        // Not fatal; ignore error.
        perror("PACKET_QDISC_BYPASS");
    }
}

static void *setup_rx_ring_v2(int sock, struct tpacket_req *req)
{
    memset(req, 0, sizeof(*req));

    // Latency-oriented settings: small blocks, modest ring size
    long page_sz        = sysconf(_SC_PAGESIZE);
    req->tp_frame_size  = 2048; // enough for typical MTU-sized L2 frames
    req->tp_block_size  = (req->tp_frame_size < page_sz) ?
                          page_sz : req->tp_frame_size;
    req->tp_block_nr    = 512;  // block_size * block_nr ~= 1MB〜2MB 程度
    req->tp_frame_nr    = (req->tp_block_size / req->tp_frame_size) *
                          req->tp_block_nr;

    if (setsockopt(sock, SOL_PACKET, PACKET_RX_RING,
                   req, sizeof(*req)) < 0) {
        perror("PACKET_RX_RING");
        return NULL;
    }

    size_t mmap_len = req->tp_block_size * req->tp_block_nr;
    void *ring = mmap(NULL, mmap_len, PROT_READ | PROT_WRITE,
                      MAP_SHARED, sock, 0);
    if (ring == MAP_FAILED) {
        perror("mmap RX_RING");
        return NULL;
    }
    return ring;
}

struct worker_arg {
    char ifname[IFNAMSIZ];
    int promisc;
    int fanout_id;
    int is_leader;
    int cpu_id;   // optional: which CPU to pin this worker to
};

static void pin_thread_to_cpu(int cpu)
{
    if (cpu < 0)
        return;

    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (pthread_setaffinity_np(pthread_self(), sizeof(set), &set) != 0) {
        perror("pthread_setaffinity_np");
    }
}

static void *worker(void *arg)
{
    struct worker_arg *wa = arg;

    // Optionally pin each worker to a CPU to improve cache locality
    if (wa->cpu_id >= 0) {
        pin_thread_to_cpu(wa->cpu_id);
    }

    int ifindex = 0;
    int sock = bind_socket(wa->ifname, &ifindex);
    if (sock < 0)
        return NULL;

    int ver = TPACKET_V2;
    if (setsockopt(sock, SOL_PACKET, PACKET_VERSION,
                   &ver, sizeof(ver)) < 0) {
        perror("PACKET_VERSION(TPACKET_V2)");
        close(sock);
        return NULL;
    }

    if (wa->is_leader && wa->promisc) {
        if (enable_promisc(sock, ifindex) < 0) {
            close(sock);
            return NULL;
        }
    }

    enable_qdisc_bypass(sock);

    // フローをCPUローカルに寄せる
    unsigned int fanout_arg = (unsigned int)wa->fanout_id |
                              (PACKET_FANOUT_CPU << 16);
    if (setsockopt(sock, SOL_PACKET, PACKET_FANOUT,
                   &fanout_arg, sizeof(fanout_arg)) < 0) {
        perror("PACKET_FANOUT");
        close(sock);
        return NULL;
    }

    struct tpacket_req req;
    void *rx_ring = setup_rx_ring_v2(sock, &req);
    if (!rx_ring) {
        close(sock);
        return NULL;
    }

    size_t mmap_len = req.tp_block_size * req.tp_block_nr;
    unsigned int frame_idx = 0;

    while (!stop_flag) {
        struct pollfd pfd = { .fd = sock, .events = POLLIN };
        int pr = poll(&pfd, 1, 1000);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR)
                continue;
            else
                continue;
        }

        while (!stop_flag) {
            struct tpacket2_hdr *tp2h =
                (struct tpacket2_hdr *)((uint8_t *)rx_ring +
                                        (frame_idx * req.tp_frame_size));
            if (!(tp2h->tp_status & TP_STATUS_USER))
                break;

            size_t pkt_len = tp2h->tp_snaplen;
            uint8_t *packet = (uint8_t *)tp2h + tp2h->tp_mac;

            if (pkt_len >= ETH_HLEN + sizeof(struct simple_proto)) {
                struct ethhdr *eth = (struct ethhdr *)packet;
                if (ntohs(eth->h_proto) == ETH_P_SIMPLE) {
                    // swap MAC addresses
                    uint8_t tmp_mac[ETH_ALEN];
                    memcpy(tmp_mac, eth->h_source, ETH_ALEN);
                    memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
                    memcpy(eth->h_dest, tmp_mac, ETH_ALEN);

                    // echo back out the same interface
                    struct sockaddr_ll tx_addr = {
                        .sll_family   = AF_PACKET,
                        .sll_protocol = htons(ETH_P_SIMPLE),
                        .sll_ifindex  = ifindex,
                        .sll_halen    = ETH_ALEN,
                    };
                    memcpy(tx_addr.sll_addr, eth->h_dest, ETH_ALEN);

                    (void)sendto(sock, packet, pkt_len, 0,
                                 (struct sockaddr *)&tx_addr,
                                 sizeof(tx_addr));
                }
            }

            tp2h->tp_status = TP_STATUS_KERNEL;
            frame_idx = (frame_idx + 1) % req.tp_frame_nr;
        }
    }

    munmap(rx_ring, mmap_len);
    close(sock);
    return NULL;
}

int main(int argc, char **argv)
{
    const char *ifname = "veth12";
    int promisc = 0;
    int threads = 4;
    int argi = 1;

    while (argi < argc && argv[argi][0] == '-') {
        if (strcmp(argv[argi], "-p") == 0) {
            promisc = 1;
        } else if (strcmp(argv[argi], "-t") == 0 && argi + 1 < argc) {
            threads = atoi(argv[++argi]);
            if (threads < 1)
                threads = 1;
        } else {
            fprintf(stderr, "usage: %s [-p] [-t threads] [ifname]\n", argv[0]);
            return 1;
        }
        argi++;
    }
    if (argi < argc)
        ifname = argv[argi];

    signal(SIGINT, handle_sigint);
    signal(SIGTERM, handle_sigint);

    // give the rest of the system time to setup (optional)
    sleep(5);

    if (threads < 1)
        threads = 1;

    int ncpus = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpus <= 0)
        ncpus = 1;

    pthread_t *tids = calloc((size_t)threads, sizeof(*tids));
    struct worker_arg *args = calloc((size_t)threads, sizeof(*args));
    if (!tids || !args) {
        free(tids);
        free(args);
        return 1;
    }

    int fanout_id = getpid() & 0xffff;

    for (int i = 0; i < threads; i++) {
        memset(&args[i], 0, sizeof(args[i]));
        strncpy(args[i].ifname, ifname, sizeof(args[i].ifname) - 1);
        args[i].ifname[sizeof(args[i].ifname) - 1] = '\0';
        args[i].promisc   = promisc;
        args[i].fanout_id = fanout_id;
        args[i].is_leader = (i == 0);

        // simple round-robin CPU assignment
        args[i].cpu_id = i % ncpus;

        if (pthread_create(&tids[i], NULL, worker, &args[i]) != 0) {
            perror("pthread_create");
            // 失敗しても他は試す
        }
    }

    for (int i = 0; i < threads; i++) {
        if (tids[i])
            pthread_join(tids[i], NULL);
    }

    free(tids);
    free(args);
    return 0;
}
