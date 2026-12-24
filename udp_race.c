/*
 * UDP Race Engine - ARM32/Linux prototype
 *
 * PURPOSE: controlled lab test of dual-WAN UDP duplication.
 * This is NOT a transparent PUBG proxy and does NOT validate encrypted
 * game responses. It handles one client and one outstanding datagram at a
 * time. Do not deploy against PUBG until protocol/session compatibility is
 * independently established.
 *
 * Build on ARM32 Linux:
 *   gcc -O2 -Wall -Wextra -o udp-race udp_race.c
 *
 * Run (example; replace interface names, target and ports):
 *   ./udp-race 0.0.0.0 45000 GAME_SERVER_IP GAME_SERVER_PORT radwan lte1
 *
 * Client sends UDP to this listener. The engine sends each datagram through
 * two sockets bound to the named interfaces, forwards the first reply, and
 * discards the other reply when it arrives. A timeout is logged if neither
 * path responds. SO_BINDTODEVICE generally requires root/CAP_NET_RAW or
 * appropriate network capability, depending on kernel configuration.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_PACKET 65507
#define DEFAULT_TIMEOUT_MS 1200

static long long mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static int make_bound_udp(const char *ifname) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
                   ifname, (socklen_t)(strlen(ifname) + 1)) < 0) {
        fprintf(stderr, "SO_BINDTODEVICE(%s): %s\n", ifname, strerror(errno));
        close(fd); return -1;
    }
    /* Bind an ephemeral source port on the selected interface. */
    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    local.sin_port = htons(0);
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        fprintf(stderr, "bind(%s): %s\n", ifname, strerror(errno));
        close(fd); return -1;
    }
    return fd;
}

static int same_peer(const struct sockaddr_in *a, const struct sockaddr_in *b) {
    return a->sin_family == b->sin_family && a->sin_port == b->sin_port &&
           a->sin_addr.s_addr == b->sin_addr.s_addr;
}

static void drain_socket(int fd) {
    unsigned char buf[2048];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n >= 0) continue;
        if (errno == EINTR) continue;
        break;
    }
}

int main(int argc, char **argv) {
    if (argc != 7) {
        fprintf(stderr, "Usage: %s LISTEN_IP LISTEN_PORT TARGET_IP TARGET_PORT IFACE_A IFACE_B\n", argv[0]);
        return 2;
    }
    const char *listen_ip = argv[1], *target_ip = argv[3];
    int listen_port = atoi(argv[2]), target_port = atoi(argv[4]);
    if (listen_port < 1 || listen_port > 65535 || target_port < 1 || target_port > 65535) {
        fprintf(stderr, "Invalid port\n"); return 2;
    }
    struct sockaddr_in target;
    memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET;
    target.sin_port = htons((uint16_t)target_port);
    if (inet_pton(AF_INET, target_ip, &target.sin_addr) != 1) {
        fprintf(stderr, "Invalid target IPv4 address\n"); return 2;
    }

    int client_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (client_fd < 0) { perror("socket listener"); return 1; }
    int reuse = 1;
    (void)setsockopt(client_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in listen_addr;
    memset(&listen_addr, 0, sizeof(listen_addr));
    listen_addr.sin_family = AF_INET;
    listen_addr.sin_port = htons((uint16_t)listen_port);
    if (inet_pton(AF_INET, listen_ip, &listen_addr.sin_addr) != 1 ||
        bind(client_fd, (struct sockaddr *)&listen_addr, sizeof(listen_addr)) < 0) {
        perror("bind listener"); close(client_fd); return 1;
    }

    int a_fd = make_bound_udp(argv[5]);
    int b_fd = make_bound_udp(argv[6]);
    if (a_fd < 0 || b_fd < 0) {
        if (a_fd >= 0) close(a_fd);
        if (b_fd >= 0) close(b_fd);
        close(client_fd); return 1;
    }

    fprintf(stderr, "UDP race lab prototype listening %s:%d -> %s:%d via %s + %s\n",
            listen_ip, listen_port, target_ip, target_port, argv[5], argv[6]);
    fprintf(stderr, "WARNING: single-client, single-outstanding-request test only; not PUBG-ready.\n");

    unsigned char packet[MAX_PACKET], reply[MAX_PACKET];
    struct sockaddr_in client;
    socklen_t client_len = sizeof(client);
    for (;;) {
        ssize_t n = recvfrom(client_fd, packet, sizeof(packet), 0,
                             (struct sockaddr *)&client, &client_len);
        if (n < 0) { if (errno == EINTR) continue; perror("recvfrom client"); break; }

        /* This prototype deliberately serializes transactions. */
        drain_socket(a_fd); drain_socket(b_fd);
        ssize_t sa = sendto(a_fd, packet, (size_t)n, 0,
                            (struct sockaddr *)&target, sizeof(target));
        int ea = errno;
        ssize_t sb = sendto(b_fd, packet, (size_t)n, 0,
                            (struct sockaddr *)&target, sizeof(target));
        int eb = errno;
        if (sa < 0 && sb < 0) {
            fprintf(stderr, "both sends failed: %s / %s\n", strerror(ea), strerror(eb));
            continue;
        }

        struct pollfd pfds[2] = {{a_fd, POLLIN, 0}, {b_fd, POLLIN, 0}};
        long long deadline = mono_ms() + DEFAULT_TIMEOUT_MS;
        int winner = -1;
        ssize_t rn = -1;
        struct sockaddr_in from;
        while (mono_ms() < deadline) {
            int remain = (int)(deadline - mono_ms());
            int pr = poll(pfds, 2, remain > 0 ? remain : 0);
            if (pr < 0 && errno == EINTR) continue;
            if (pr <= 0) break;
            for (int i = 0; i < 2; i++) {
                if (pfds[i].revents & POLLIN) {
                    socklen_t fl = sizeof(from);
                    rn = recvfrom(pfds[i].fd, reply, sizeof(reply), 0,
                                  (struct sockaddr *)&from, &fl);
                    if (rn >= 0 && same_peer(&from, &target)) { winner = i; break; }
                }
            }
            if (winner >= 0) break;
        }
        if (winner >= 0) {
            if (sendto(client_fd, reply, (size_t)rn, 0,
                       (struct sockaddr *)&client, client_len) < 0)
                perror("forward reply");
            fprintf(stderr, "winner=%s reply_bytes=%ld\n", winner == 0 ? argv[5] : argv[6], (long)rn);
            /* Drain the losing copy so it cannot be mistaken for next reply. */
            drain_socket(a_fd); drain_socket(b_fd);
        } else {
            fprintf(stderr, "timeout: no reply within %d ms\n", DEFAULT_TIMEOUT_MS);
        }
    }
    close(a_fd); close(b_fd); close(client_fd);
    return 0;
}
