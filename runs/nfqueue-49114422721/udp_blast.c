
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

struct worker_arg {
    const char *ip;
    int port;
    int pkt_size;
    double duration;
    uint64_t tx_pkts;
    uint64_t tx_bytes;
};

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static void *worker_fn(void *p) {
    struct worker_arg *arg = (struct worker_arg *)p;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int sndbuf = 8 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(arg->port);
    inet_pton(AF_INET, arg->ip, &dst.sin_addr);
    connect(fd, (struct sockaddr *)&dst, sizeof(dst));

    unsigned char payload[1500];
    memset(payload, 'U', sizeof(payload));
    // Warm up first packet so NFQUEUE verdict completes before streaming.
    send(fd, payload, arg->pkt_size, 0);
    usleep(30000);

    enum { BATCH = 64 };
    struct iovec iovs[BATCH];
    struct mmsghdr msgs[BATCH];
    for (int i = 0; i < BATCH; i++) {
        memset(&msgs[i], 0, sizeof(msgs[i]));
        iovs[i].iov_base = payload;
        iovs[i].iov_len = arg->pkt_size;
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }

    double end = now_sec() + arg->duration;
    uint64_t pkts = 0;
    while (now_sec() < end) {
        int n = sendmmsg(fd, msgs, BATCH, 0);
        if (n > 0) pkts += n;
    }
    close(fd);
    arg->tx_pkts = pkts;
    arg->tx_bytes = pkts * (uint64_t)arg->pkt_size;
    return NULL;
}

int main(int argc, char **argv) {
    const char *ip = argv[1];
    int port = atoi(argv[2]);
    int pkt_size = atoi(argv[3]);
    int workers = atoi(argv[4]);
    double duration = atof(argv[5]);

    pthread_t th[32];
    struct worker_arg args[32];
    if (workers > 32) workers = 32;
    double t0 = now_sec();
    for (int i = 0; i < workers; i++) {
        args[i].ip = ip;
        args[i].port = port;
        args[i].pkt_size = pkt_size;
        args[i].duration = duration;
        args[i].tx_pkts = 0;
        args[i].tx_bytes = 0;
        pthread_create(&th[i], NULL, worker_fn, &args[i]);
    }
    uint64_t total_pkts = 0, total_bytes = 0;
    for (int i = 0; i < workers; i++) {
        pthread_join(th[i], NULL);
        total_pkts += args[i].tx_pkts;
        total_bytes += args[i].tx_bytes;
    }
    double elapsed = now_sec() - t0;
    double mbps = (total_bytes * 8.0) / elapsed / 1e6;
    printf("{\"tx_pkts\": %llu, \"tx_bytes\": %llu, \"tx_mbps\": %.1f}\n",
           (unsigned long long)total_pkts, (unsigned long long)total_bytes, mbps);
    return 0;
}
