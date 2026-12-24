/*
 * UDP RACE v2 - fixed-source-port UDP duplication test engine
 *
 * IMPORTANT:
 * - Lab prototype only. Not a transparent proxy and not PUBG-ready.
 * - One client and one outstanding request at a time.
 * - Sends each datagram to one fixed target through two independent UDP
 *   sockets bound to distinct source ports. RouterOS can classify those
 *   ports in prerouting and select separate routing tables.
 * - It does not inspect/validate PUBG's encrypted protocol or discover game
 *   endpoints. Test only against a UDP echo server you control.
 *
 * Usage:
 *   udp-race-v2 LISTEN_IP LISTEN_PORT TARGET_IP TARGET_PORT SOURCE_IP PORT_A PORT_B [TIMEOUT_MS]
 *
 * Example syntax only (documentation-only TEST-NET address):
 *   udp-race-v2 172.31.255.2 45000 192.0.2.10 45010 172.31.255.2 45001 45002 1200
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_PACKET 65507
#define DEFAULT_TIMEOUT_MS 1200

static long long now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static int parse_port(const char *s, int *out) {
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || end == s || *end != '\0' || v < 1 || v > 65535) return -1;
    *out = (int)v;
    return 0;
}

static int parse_timeout(const char *s, int *out) {
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || end == s || *end != '\0' || v < 50 || v > 10000) return -1;
    *out = (int)v;
    return 0;
}

static int make_udp_bound(const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, ip, &local.sin_addr) != 1) {
        errno = EINVAL;
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static int same_peer(const struct sockaddr_in *a, const struct sockaddr_in *b) {
    return a->sin_family == b->sin_family &&
           a->sin_port == b->sin_port &&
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
    if (argc != 8 && argc != 9) {
        fprintf(stderr,
            "Usage: %s LISTEN_IP LISTEN_PORT TARGET_IP TARGET_PORT SOURCE_IP PORT_A PORT_B [TIMEOUT_MS]\n",
            argv[0]);
        return 2;
    }

    int listen_port, target_port, port_a, port_b;
    int timeout_ms = DEFAULT_TIMEOUT_MS;
    if (parse_port(argv[2], &listen_port) ||
        parse_port(argv[4], &target_port) ||
        parse_port(argv[6], &port_a) ||
        parse_port(argv[7], &port_b) ||
        (argc == 9 && parse_timeout(argv[8], &timeout_ms))) {
        fprintf(stderr, "Invalid port or timeout value.\n");
        return 2;
    }
    if (port_a == port_b) {
        fprintf(stderr, "PORT_A and PORT_B must be different.\n");
        return 2;
    }

    struct sockaddr_in target;
    memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET;
    target.sin_port = htons((unsigned short)target_port);
    if (inet_pton(AF_INET, argv[3], &target.sin_addr) != 1) {
        fprintf(stderr, "Invalid TARGET_IP. IPv4 only.\n");
        return 2;
    }

    int listener = make_udp_bound(argv[1], listen_port);
    if (listener < 0) {
        perror("bind listener");
        return 1;
    }
    int path_a = make_udp_bound(argv[5], port_a);
    if (path_a < 0) {
        perror("bind path A");
        close(listener);
        return 1;
    }
    int path_b = make_udp_bound(argv[5], port_b);
    if (path_b < 0) {
        perror("bind path B");
        close(path_a);
        close(listener);
        return 1;
    }

    fprintf(stderr,
        "UDP RACE v2 lab started: listen=%s:%d target=%s:%d source=%s ports=%d/%d timeout=%dms\n",
        argv[1], listen_port, argv[3], target_port, argv[5], port_a, port_b, timeout_ms);
    fprintf(stderr,
        "NOTICE: fixed-port relay prototype; one client/request; no transparent interception or PUBG protocol validation.\n");

    unsigned char packet[MAX_PACKET];
    unsigned char reply[MAX_PACKET];

    for (;;) {
        struct sockaddr_in client;
        socklen_t client_len = sizeof(client);
        ssize_t n = recvfrom(listener, packet, sizeof(packet), 0,
                             (struct sockaddr *)&client, &client_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("recvfrom listener");
            break;
        }

        drain_socket(path_a);
        drain_socket(path_b);

        int sent_a = sendto(path_a, packet, (size_t)n, 0,
                            (struct sockaddr *)&target, sizeof(target)) >= 0;
        int err_a = errno;
        int sent_b = sendto(path_b, packet, (size_t)n, 0,
                            (struct sockaddr *)&target, sizeof(target)) >= 0;
        int err_b = errno;

        if (!sent_a && !sent_b) {
            fprintf(stderr, "Both sends failed: A=%s B=%s\n",
                    strerror(err_a), strerror(err_b));
            continue;
        }

        struct pollfd pfds[2];
        pfds[0].fd = path_a; pfds[0].events = POLLIN; pfds[0].revents = 0;
        pfds[1].fd = path_b; pfds[1].events = POLLIN; pfds[1].revents = 0;

        long long deadline = now_ms() + timeout_ms;
        int winner = -1;
        ssize_t reply_len = -1;

        while (now_ms() < deadline) {
            long long remaining = deadline - now_ms();
            int wait_ms = remaining > 0 ? (int)remaining : 0;
            int pr = poll(pfds, 2, wait_ms);
            if (pr < 0 && errno == EINTR) continue;
            if (pr <= 0) break;

            for (int i = 0; i < 2; i++) {
                if (!(pfds[i].revents & POLLIN)) continue;
                struct sockaddr_in from;
                socklen_t from_len = sizeof(from);
                ssize_t got = recvfrom(pfds[i].fd, reply, sizeof(reply), 0,
                                       (struct sockaddr *)&from, &from_len);
                if (got >= 0 && same_peer(&from, &target)) {
                    winner = i;
                    reply_len = got;
                    break;
                }
            }
            if (winner >= 0) break;
            pfds[0].revents = pfds[1].revents = 0;
        }

        if (winner >= 0) {
            if (sendto(listener, reply, (size_t)reply_len, 0,
                       (struct sockaddr *)&client, client_len) < 0) {
                perror("send reply to client");
            }
            fprintf(stderr, "First reply won on path %c (%ld bytes).\n",
                    winner == 0 ? 'A' : 'B', (long)reply_len);
            drain_socket(path_a);
            drain_socket(path_b);
        } else {
            fprintf(stderr, "No valid reply before timeout (%d ms).\n", timeout_ms);
        }
    }

    close(path_a);
    close(path_b);
    close(listener);
    return 0;
}
