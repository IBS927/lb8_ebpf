このプロジェクトでは、FPGA TOEからくるTCPのL2,L3,L4パケットではない独自ヘッダがついたパケットをコンテナに高速で送信するeBPFのコードを作成します。
このプロジェクトでは、固定のIP,MACADDRESSがついたコンテナにパケットを投げます。このフォルダにはsimple.cがありますがこれはICMPをtc ingressでフックしてコンテナにリダイレクトしてコンテナからのレスポンスもtc ingressでフックして物理NICにリダイレクトしています。もし参考になる部分があればこれを参考にしてください。
FPGA TOEからは以下のような64byteの独自ヘッダがついたパケットが届きます。それをTC Ingressで解析して独自ヘッダの代わりにL3ヘッダまでつけてコンテナにbpf_redirect_peer()を用いてリダイレクトしてください。その際パケットの長さが変わると思うのですが、bpf_skb_adjust_roomなどを用いて調整してください。宛先MAC,SRCのIP,MACは定数で構いません。これはsimple.cと同じです。宛先のIPはappNotification_ipAddressです。今回はL3パケットなのでportはなくて大丈夫です。また、session IDとctrl_modeはL3パケットのボディの先頭に入れてください。他のヘッダは使わないです。つまり、FPGA TOEからこのヘッダがついたパケットがくるのでL2,L3ヘッダに付け替えてコンテナにbpf_redirect_peer()で送ってください。その際のveth名は定数で構いません。
またその逆もやってもらいます。つまり、コンテナのホスト側のethでtc ingressでフックしてL3ヘッダがついたパケットを取り除いて下の独自ヘッダを入れてもらいます。destCoreNumは0xffffにセッションIDやctrl_modeはレスポンスのL3パケットのボディの先頭にsessionIDとctrl_modeが入っているのでそれらをみてヘッダに入れてください。このヘッダにしたらbpf_redirect()でFPGAのNICにリダイレクトしてください。
またこれに対応したコンテナアプリケーションも作成してください。コンテナアプリケーションは、AF_PACKET+mmapでやりとりして上のsessionID,ctrl_modeを保持します。簡単なechoアプリケーションを作成してください。
FPGAから来るパケットにはL2,L3ヘッダがついておらず先頭がtoe_512_headerになります。IP,Etherは定数に入力できるようにしておいてダミーの値を入れてください。L3パケットにはIPPROTO_RAWでお願いします。またIPヘッダのチェックサムの計算はちゃんと行なってください。またFPGA->コンテナ方向のペイロードにはsessionID,ctrl_modeをつけた簡単なプロトコル+元のペイロードとしてください。逆はsessionID,ctrl_modeをつけた簡単なプロトコルを取り除いたペイロードを512byteのヘッダの後につけてください。appNotification_lengthは元ペイロード長です。dst_portは常に0で大丈夫です。veth/NIC名とifindexはダミーを入れて後で自分が入れ直します。パケットはネットワークバイトオーダーではなくホスト順で送ってきます。
標準MTU(1500)想定でパケットサイズを変えてください。コンテナのIPは192.168.11.12で固定でveth12がコンテナ側、eth12がホスト側のNICになります。FPGA TOEのNIC名は後で自分が入れます。
また、L3までのパケットでL4は無しでお願いします。TTL/TOS/ID/DFビットは適当な固定の値を入れてください。
簡単なプロトコルとは、uint16_le sessionID; uint16_le ctrl_mode; の計4バイトでありこれクォ先頭に、その後に元ペイロードをそのまま続ける
typedef struct toe_512_header{
  unsigned short destCoreNum;//                = tmp_word.data( 15,  0);<
  unsigned short appNotification_length;//     = tmp_word.data( 31, 16);<
  unsigned int   appNotification_ipAddress;//  = tmp_word.data( 63, 32);<
  unsigned short appNotification_dstPort;//    = tmp_word.data( 79, 64);<
  unsigned short sessionID;//                  = tmp_word.data( 95, 80);<

  // 0: tcp  stream data
  // 1: req  listen to toe
  // 2: resp listne to toe
  // 3: req  open   to toe
  // 4: resp opne   to toe
  // 5: close req   to toe from upper
  // 6: close req   from toe to upper 
  unsigned short ctrl_mode;//                  = tmp_word.data( 111, 96);
  
  // this value is used to return value fromHost2User OR
  //                    to indicate proxy filter ID fromHost2Mcore
  //                    Mcore reads this value and determines filter function
  short result_state; //              = tmp_word.data( 127, 112);

  //
  short result_value; //              = tmp_word.data( 143, 128);

  //
  short app_id;       //              = tmp_word.data( 159, 144);
  
  unsigned int verify_pkt;
  
  uint32_t dummy1;
  uint32_t dummy2;
  uint32_t dummy3;
  uint32_t dummy4;
  uint32_t dummy5;
  uint32_t dummy6;
  uint16_t pf_id;
  uint16_t pf_id_verify;
  uint32_t dummy7;
  uint32_t dummy8;
  uint32_t dummy9;

} *header_t;
