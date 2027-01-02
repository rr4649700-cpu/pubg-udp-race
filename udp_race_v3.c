/*
 * UDP Race V3 - concurrent direct-path transaction relay (LAB ONLY)
 *
 * This is NOT a transparent PUBG proxy. It uses one configured UDP target.
 * Each client datagram gets two independent sockets and unique source ports,
 * so replies are isolated per transaction even when transactions overlap.
 *
 * RouterOS must route SOURCE PORT RANGE A via Dish and RANGE B via LTE.
 * Do not deploy until those rules are separately reviewed and tested.
 *
 * Usage:
 * udp-race-v3 LISTEN_IP LISTEN_PORT TARGET_IP TARGET_PORT SOURCE_IP
 *             A_FIRST A_LAST B_FIRST B_LAST [TIMEOUT_MS]
 *
 * This request/response relay does not support unsolicited server datagrams,
 * protocol endpoint discovery, NAT identity unification, or PUBG validation.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_PACKET 65507
#define MAX_TX 64
#define DEFAULT_TIMEOUT_MS 1200
#define PORT_COOLDOWN_MS 30000

typedef struct {
    int active, a_fd, b_fd, replied;
    int a_port, b_port;
    long long deadline, release_at;
    struct sockaddr_in client;
    socklen_t client_len;
} transaction;

static volatile sig_atomic_t stopping;
static void on_signal(int sig) { (void)sig; stopping = 1; }

static long long now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static int port_arg(const char *s, int *v) {
    char *e = NULL; errno = 0; long n = strtol(s, &e, 10);
    if (errno || e == s || *e || n < 1 || n > 65535) return -1;
    *v = (int)n; return 0;
}
static int timeout_arg(const char *s, int *v) {
    if (port_arg(s, v) || *v < 50 || *v > 10000) return -1;
    return 0;
}
static int udp_bound(const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a; memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1 ||
        bind(fd, (struct sockaddr *)&a, sizeof(a))) {
        int saved = errno ? errno : EINVAL; close(fd); errno = saved; return -1;
    }
    return fd;
}
static int peer_equal(const struct sockaddr_in *a, const struct sockaddr_in *b) {
    return a->sin_family == b->sin_family && a->sin_port == b->sin_port &&
           a->sin_addr.s_addr == b->sin_addr.s_addr;
}
static void tx_close(transaction *t) {
    if (t->a_fd >= 0) close(t->a_fd);
    if (t->b_fd >= 0) close(t->b_fd);
    t->a_fd = t->b_fd = -1; t->active = 0;
}

int main(int argc, char **argv) {
    if (argc != 10 && argc != 11) {
        fprintf(stderr, "Usage: %s LISTEN_IP LISTEN_PORT TARGET_IP TARGET_PORT SOURCE_IP A_FIRST A_LAST B_FIRST B_LAST [TIMEOUT_MS]\n", argv[0]);
        return 2;
    }
    int listen_port, target_port, af, al, bf, bl, timeout = DEFAULT_TIMEOUT_MS;
    if (port_arg(argv[2], &listen_port) || port_arg(argv[4], &target_port) ||
        port_arg(argv[6], &af) || port_arg(argv[7], &al) ||
        port_arg(argv[8], &bf) || port_arg(argv[9], &bl) ||
        (argc == 11 && timeout_arg(argv[10], &timeout)) ||
        af > al || bf > bl || (af <= bl && bf <= al)) {
        fprintf(stderr, "Invalid ports/ranges: ranges must be valid and non-overlapping.\n");
        return 2;
    }
    if ((al - af + 1) < MAX_TX || (bl - bf + 1) < MAX_TX) {
        fprintf(stderr, "Each source-port range must contain at least %d ports.\n", MAX_TX);
        return 2;
    }

    struct sockaddr_in target; memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET; target.sin_port = htons((uint16_t)target_port);
    if (inet_pton(AF_INET, argv[3], &target.sin_addr) != 1) {
        fprintf(stderr, "TARGET_IP must be IPv4.\n"); return 2;
    }
    int listener = udp_bound(argv[1], listen_port);
    if (listener < 0) { perror("listener bind"); return 1; }

    transaction tx[MAX_TX];
    long long a_used[65536] = {0}, b_used[65536] = {0};
    memset(tx, 0, sizeof(tx));
    for (int i = 0; i < MAX_TX; i++) tx[i].a_fd = tx[i].b_fd = -1;
    int next_a = af, next_b = bf;
    signal(SIGINT, on_signal); signal(SIGTERM, on_signal);
    fprintf(stderr, "UDP Race V3 LAB: listen %s:%d -> target %s:%d; A=%d-%d B=%d-%d; timeout=%dms; max=%d\n",
            argv[1], listen_port, argv[3], target_port, af, al, bf, bl, timeout, MAX_TX);

    unsigned char packet[MAX_PACKET], reply[MAX_PACKET];
    while (!stopping) {
        struct pollfd pf[MAX_TX * 2 + 1];
        int map_tx[MAX_TX * 2 + 1], map_path[MAX_TX * 2 + 1], nf = 1;
        pf[0].fd = listener; pf[0].events = POLLIN; pf[0].revents = 0;
        map_tx[0] = -1; map_path[0] = -1;
        long long now = now_ms(), nearest = now + 250;

        for (int i = 0; i < MAX_TX; i++) {
            if (!tx[i].active) continue;
            if (now >= tx[i].deadline) { tx_close(&tx[i]); continue; }
            if (tx[i].deadline < nearest) nearest = tx[i].deadline;
            pf[nf] = (struct pollfd){tx[i].a_fd, POLLIN, 0};
            map_tx[nf] = i; map_path[nf++] = 0;
            pf[nf] = (struct pollfd){tx[i].b_fd, POLLIN, 0};
            map_tx[nf] = i; map_path[nf++] = 1;
        }
        int wait = (int)(nearest - now); if (wait < 0) wait = 0;
        int pr = poll(pf, (nfds_t)nf, wait);
        if (pr < 0 && errno != EINTR) { perror("poll"); break; }

        /* Process replies before admitting more requests. */
        for (int k = 1; k < nf; k++) {
            if (!(pf[k].revents & POLLIN)) continue;
            int i = map_tx[k], path = map_path[k];
            if (i < 0 || !tx[i].active || tx[i].replied) continue;
            struct sockaddr_in from; socklen_t fl = sizeof(from);
            ssize_t n = recvfrom(pf[k].fd, reply, sizeof(reply), 0,
                                 (struct sockaddr *)&from, &fl);
            if (n < 0 || !peer_equal(&from, &target)) continue;
            if (sendto(listener, reply, (size_t)n, 0,
                       (struct sockaddr *)&tx[i].client, tx[i].client_len) >= 0) {
                tx[i].replied = 1;
                tx[i].release_at = now_ms() + PORT_COOLDOWN_MS;
                fprintf(stderr, "winner=%c client=%s:%u bytes=%ld\n",
                        path ? 'B' : 'A', inet_ntoa(tx[i].client.sin_addr),
                        ntohs(tx[i].client.sin_port), (long)n);
            }
        }

        if (!(pf[0].revents & POLLIN)) continue;
        struct sockaddr_in client; socklen_t cl = sizeof(client);
        ssize_t n = recvfrom(listener, packet, sizeof(packet), 0,
                             (struct sockaddr *)&client, &cl);
        if (n < 0) { if (errno == EINTR) continue; perror("recvfrom"); continue; }

        int slot = -1;
        for (int i = 0; i < MAX_TX; i++) if (!tx[i].active) { slot = i; break; }
        if (slot < 0) { fprintf(stderr, "drop: transaction table full\n"); continue; }

        int pa = -1, pb = -1;
        for (int tries = 0; tries <= al - af; tries++) {
            int p = next_a++; if (next_a > al) next_a = af;
            if (a_used[p] <= now_ms()) { pa = p; break; }
        }
        for (int tries = 0; tries <= bl - bf; tries++) {
            int p = next_b++; if (next_b > bl) next_b = bf;
            if (b_used[p] <= now_ms()) { pb = p; break; }
        }
        if (pa < 0 || pb < 0) { fprintf(stderr, "drop: source-port pool cooling down\n"); continue; }

        int fa = udp_bound(argv[5], pa), fb = udp_bound(argv[5], pb);
        if (fa < 0 || fb < 0) {
            if (fa >= 0) close(fa);
            if (fb >= 0) close(fb);
            a_used[pa] = b_used[pb] = now_ms() + PORT_COOLDOWN_MS;
            fprintf(stderr, "drop: bind path socket: %s\n", strerror(errno)); continue;
        }
        tx[slot].active = 1; tx[slot].a_fd = fa; tx[slot].b_fd = fb;
        tx[slot].a_port = pa; tx[slot].b_port = pb;
        tx[slot].client = client; tx[slot].client_len = cl;
        tx[slot].deadline = now_ms() + timeout; tx[slot].replied = 0;
        a_used[pa] = b_used[pb] = tx[slot].deadline + PORT_COOLDOWN_MS;
        int sa = sendto(fa, packet, (size_t)n, 0, (struct sockaddr *)&target, sizeof(target));
        int ea = errno;
        int sb = sendto(fb, packet, (size_t)n, 0, (struct sockaddr *)&target, sizeof(target));
        int eb = errno;
        if (sa < 0 && sb < 0) {
            fprintf(stderr, "both sends failed A=%s B=%s\n", strerror(ea), strerror(eb));
            tx_close(&tx[slot]);
        } else if (sa < 0 || sb < 0) {
            fprintf(stderr, "partial send A=%s B=%s\n",
                    sa < 0 ? strerror(ea) : "ok", sb < 0 ? strerror(eb) : "ok");
        }
    }
    for (int i = 0; i < MAX_TX; i++) if (tx[i].active) tx_close(&tx[i]);
    close(listener);
    return 0;
}
