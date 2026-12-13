
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    int port = atoi(argv[1]);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    int rcvbuf = 16 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct timeval tv = {0, 100000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        return 1;
    }

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    enum { BATCH = 64 };
    static unsigned char bufs[BATCH][2048];
    struct iovec iovs[BATCH];
    struct mmsghdr msgs[BATCH];
    for (int i = 0; i < BATCH; i++) {
        memset(&msgs[i], 0, sizeof(msgs[i]));
        iovs[i].iov_base = bufs[i];
        iovs[i].iov_len = sizeof(bufs[i]);
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }

    uint64_t pkts = 0, bytes = 0;
    double first_ts = 0.0, last_ts = 0.0;
    while (!g_stop) {
        int n = recvmmsg(fd, msgs, BATCH, 0, NULL);
        if (n > 0) {
            double t = now_sec();
            if (first_ts == 0.0) first_ts = t;
            last_ts = t;
            for (int i = 0; i < n; i++) {
                pkts++;
                bytes += msgs[i].msg_len;
            }
        }
    }
    double elapsed = (last_ts > first_ts) ? (last_ts - first_ts) : 1.0;
    double mbps = (bytes * 8.0) / elapsed / 1e6;
    printf("{\"rx_pkts\": %llu, \"rx_bytes\": %llu, \"elapsed_s\": %.3f, \"rx_mbps\": %.1f}\n",
           (unsigned long long)pkts, (unsigned long long)bytes, elapsed, mbps);
    fflush(stdout);
    close(fd);
    return 0;
}
