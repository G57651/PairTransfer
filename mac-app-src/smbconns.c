// smbconns.c —— 从内核 sysctl 直读 TCP 连接表
// macOS 26 起,本进程直接 spawn netstat/lsof 时系统会出于隐私限制省略 Internet 套接字表
// (只留 UNIX 套接字与统计,静默空结果);sysctl 的内核接口不受此限制,故改走 sysctl。
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <netinet/in.h>
#include <netinet/in_pcb.h>
#include <netinet/tcp.h>
#include <netinet/tcp_var.h>
#include <netinet/tcp_fsm.h>
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// 统计本地端口 445(SMB)上状态为 ESTABLISHED 的 IPv4 连接(排除 127.*)。
// 向 out 写入 "数量|ip1,ip2,..."。
// 返回连接数;负数表示 sysctl 读取失败或被隐私策略限制,调用方应提示授权。
int smb_client_list(char *out, int maxlen) {
    snprintf(out, maxlen, "0|");
    char *buf = NULL;
    size_t len = 0;
    for (int attempt = 0; attempt < 3; attempt++) {
        len = 0;
        if (sysctlbyname("net.inet.tcp.pcblist", NULL, &len, NULL, 0) != 0) return -1;
        buf = (char *)malloc(len);
        if (buf == NULL) return -1;
        size_t actual = len;
        if (sysctlbyname("net.inet.tcp.pcblist", buf, &actual, NULL, 0) == 0) {
            len = actual;
            break;
        }
        int saved = errno;
        free(buf);
        buf = NULL;
        if (saved != ENOMEM || attempt == 2) return -1;
    }
    if (buf == NULL) return -1;
    // 正常系统至少有几十个 TCP 套接字;仅剩表头时说明本进程未获信任
    if (len < 128) { free(buf); snprintf(out, maxlen, "0|"); return -2; }

    int count = 0;
    char ips[512];
    ips[0] = '\0';
    size_t used = 0;
    struct xinpgen *hdr = (struct xinpgen *)buf;
    if (len < sizeof(struct xinpgen) || hdr->xig_len < sizeof(struct xinpgen)) { free(buf); return -1; }
    unsigned char *p = (unsigned char *)buf + hdr->xig_len;
    unsigned char *end = (unsigned char *)buf + len;

    while (p + sizeof(struct xinpgen) <= end) {
        u_int32_t elen = ((struct xinpgen *)p)->xig_len;
        if (elen <= sizeof(struct xinpgen) || (size_t)(p - (unsigned char *)buf) + elen > len) break;
        if (elen >= sizeof(struct xtcpcb)) {
            struct xtcpcb *xt = (struct xtcpcb *)p;
            if (xt->xt_tp.t_state == TCPS_ESTABLISHED &&
                (xt->xt_inp.inp_vflag & INP_IPV4) &&
                ntohs(xt->xt_inp.inp_lport) == 445) {
                struct in_addr f = xt->xt_inp.inp_dependfaddr.inp46_foreign.ia46_addr4;
                char ip[INET_ADDRSTRLEN];
                if (inet_ntop(AF_INET, &f, ip, sizeof(ip)) != NULL && strncmp(ip, "127.", 4) != 0) {
                    count++;
                    size_t n = strlen(ip);
                    if (used + n + 2 < sizeof(ips)) {
                        if (used > 0) ips[used++] = ',';
                        memcpy(ips + used, ip, n);
                        used += n;
                        ips[used] = '\0';
                    }
                }
            }
        }
        p += elen;
    }
    free(buf);
    snprintf(out, maxlen, "%d|%s", count, ips);
    return count;
}
