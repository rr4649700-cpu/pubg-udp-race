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

/* UDP Race V4: stable local source-port pair per client IPv4:port flow.
 * LAB ONLY: one fixed target; no PUBG endpoint discovery or protocol validation.
 * The two WANs still expose two independent public NAT identities.
 * Usage: udp-race-v4 LISTEN_IP LISTEN_PORT TARGET_IP TARGET_PORT SOURCE_IP A_FIRST A_LAST B_FIRST B_LAST [IDLE_MS]
 */
#define MAX_PACKET 65507
#define MAX_FLOWS 32
#define DEDUP_SLOTS 64
#define DEDUP_WINDOW_MS 100
#define DEFAULT_IDLE_MS 120000
#define PORT_COOLDOWN_MS 30000
#define POLL_MS 100

typedef struct { uint32_t hash; uint16_t len; long long at; } fingerprint;
typedef struct {
    int active, a_fd, b_fd, a_port, b_port;
    struct sockaddr_in client;
    long long last_seen;
    fingerprint seen[DEDUP_SLOTS];
    unsigned int seen_next;
    uint64_t rx_client, tx_a, tx_b, rx_a, rx_b, tx_client, dup_drop;
} flow;

static volatile sig_atomic_t stopping;
static void on_signal(int sig) { (void)sig; stopping = 1; }
static long long now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static int parse_port(const char *s, int *v) {
    char *e = NULL; errno = 0; long n = strtol(s, &e, 10);
    if (errno || e == s || *e || n < 1 || n > 65535) return -1;
    *v = (int)n; return 0;
}
static int parse_idle(const char *s, int *v) {
    char *e = NULL; errno = 0; long n = strtol(s, &e, 10);
    if (errno || e == s || *e || n < 1000 || n > 3600000) return -1;
    *v = (int)n; return 0;
}
static int bind_udp(const char *ip, int port) {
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
static int same_addr(const struct sockaddr_in *a, const struct sockaddr_in *b) {
    return a->sin_family == b->sin_family && a->sin_port == b->sin_port &&
           a->sin_addr.s_addr == b->sin_addr.s_addr;
}
static uint32_t packet_hash(const unsigned char *p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}
static int duplicate_reply(flow *f, const unsigned char *p, size_t n, long long now) {
    uint32_t h = packet_hash(p, n);
    for (int i = 0; i < DEDUP_SLOTS; i++) {
        fingerprint *x = &f->seen[i];
        if (x->at && now - x->at <= DEDUP_WINDOW_MS && x->hash == h && x->len == n) return 1;
    }
    fingerprint *x = &f->seen[f->seen_next++ % DEDUP_SLOTS];
    x->hash = h; x->len = (uint16_t)n; x->at = now;
    return 0;
}
static void close_flow(flow *f, long long *a_used, long long *b_used) {
    if (!f->active) return;
    if (f->a_fd >= 0) close(f->a_fd);
    if (f->b_fd >= 0) close(f->b_fd);
    long long release = now_ms() + PORT_COOLDOWN_MS;
    a_used[f->a_port] = release; b_used[f->b_port] = release;
    memset(f, 0, sizeof(*f)); f->a_fd = f->b_fd = -1;
}
static int alloc_port(int first, int last, int *next, long long *used, long long now) {
    int count = last - first + 1;
    for (int i = 0; i < count; i++) {
        int p = *next; (*next)++; if (*next > last) *next = first;
        if (used[p] <= now) return p;
    }
    return -1;
}
static int find_flow(flow *fs, const struct sockaddr_in *client) {
    for (int i = 0; i < MAX_FLOWS; i++)
        if (fs[i].active && same_addr(&fs[i].client, client)) return i;
    return -1;
}
static int create_flow(flow *f, const struct sockaddr_in *client, const char *src,
                       int af, int al, int bf, int bl, int *na, int *nb,
                       long long *au, long long *bu, long long now) {
    int pa = alloc_port(af, al, na, au, now), pb = alloc_port(bf, bl, nb, bu, now);
    if (pa < 0 || pb < 0) { errno = EADDRNOTAVAIL; return -1; }
    int a = bind_udp(src, pa);
    if (a < 0) { au[pa] = bu[pb] = now + PORT_COOLDOWN_MS; return -1; }
    int b = bind_udp(src, pb);
    if (b < 0) { int e = errno; close(a); au[pa] = bu[pb] = now + PORT_COOLDOWN_MS; errno = e; return -1; }
    memset(f, 0, sizeof(*f)); f->active = 1; f->a_fd = a; f->b_fd = b;
    f->a_port = pa; f->b_port = pb; f->client = *client; f->last_seen = now;
    return 0;
}
static void log_flow(const flow *f, const char *tag) {
    char ip[INET_ADDRSTRLEN] = "?"; inet_ntop(AF_INET, &f->client.sin_addr, ip, sizeof(ip));
    fprintf(stderr, "%s %s:%u ports=%d/%d client=%llu tx=%llu/%llu rx=%llu/%llu forwarded=%llu dup=%llu\n",
        tag, ip, ntohs(f->client.sin_port), f->a_port, f->b_port,
        (unsigned long long)f->rx_client, (unsigned long long)f->tx_a,
        (unsigned long long)f->tx_b, (unsigned long long)f->rx_a,
        (unsigned long long)f->rx_b, (unsigned long long)f->tx_client,
        (unsigned long long)f->dup_drop);
}
int main(int argc, char **argv) {
    if (argc != 10 && argc != 11) {
        fprintf(stderr, "Usage: %s LISTEN_IP LISTEN_PORT TARGET_IP TARGET_PORT SOURCE_IP A_FIRST A_LAST B_FIRST B_LAST [IDLE_MS]\n", argv[0]); return 2;
    }
    int lp, tp, af, al, bf, bl, idle = DEFAULT_IDLE_MS;
    if (parse_port(argv[2], &lp) || parse_port(argv[4], &tp) ||
        parse_port(argv[6], &af) || parse_port(argv[7], &al) ||
        parse_port(argv[8], &bf) || parse_port(argv[9], &bl) ||
        (argc == 11 && parse_idle(argv[10], &idle)) || af > al || bf > bl ||
        (af <= bl && bf <= al) || al-af+1 < MAX_FLOWS || bl-bf+1 < MAX_FLOWS) {
        fprintf(stderr, "Invalid ports/ranges; each disjoint range needs >=%d ports; idle 1000..3600000ms.\n", MAX_FLOWS); return 2;
    }
    struct sockaddr_in target; memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET; target.sin_port = htons((uint16_t)tp);
    if (inet_pton(AF_INET, argv[3], &target.sin_addr) != 1) { fprintf(stderr, "TARGET_IP must be IPv4\n"); return 2; }
    int listener = bind_udp(argv[1], lp);
    if (listener < 0) { perror("listener bind"); return 1; }
    flow fs[MAX_FLOWS]; memset(fs, 0, sizeof(fs));
    for (int i=0;i<MAX_FLOWS;i++) fs[i].a_fd=fs[i].b_fd=-1;
    long long au[65536]={0}, bu[65536]={0}; int na=af, nb=bf;
    signal(SIGINT,on_signal); signal(SIGTERM,on_signal);
    fprintf(stderr,"UDP Race V4 LAB listen=%s:%d target=%s:%d source=%s A=%d-%d B=%d-%d maxflows=%d idle=%d dedup=%d\n",
        argv[1],lp,argv[3],tp,argv[5],af,al,bf,bl,MAX_FLOWS,idle,DEDUP_WINDOW_MS);
    unsigned char buf[MAX_PACKET];
    while (!stopping) {
        struct pollfd pf[1+MAX_FLOWS*2]; int mi[1+MAX_FLOWS*2], mp[1+MAX_FLOWS*2], nf=1;
        pf[0]=(struct pollfd){listener,POLLIN,0}; mi[0]=mp[0]=-1;
        long long now=now_ms();
        for(int i=0;i<MAX_FLOWS;i++) if(fs[i].active) {
            if(now-fs[i].last_seen>=idle) { log_flow(&fs[i],"FLOW_EXPIRE"); close_flow(&fs[i],au,bu); continue; }
            pf[nf]=(struct pollfd){fs[i].a_fd,POLLIN,0}; mi[nf]=i; mp[nf++]=0;
            pf[nf]=(struct pollfd){fs[i].b_fd,POLLIN,0}; mi[nf]=i; mp[nf++]=1;
        }
        int pr=poll(pf,(nfds_t)nf,POLL_MS);
        if(pr<0 && errno!=EINTR) { perror("poll"); break; }
        for(int k=1;k<nf;k++) if(pf[k].revents&POLLIN) {
            int i=mi[k], path=mp[k]; if(i<0||!fs[i].active) continue;
            struct sockaddr_in from; socklen_t fl=sizeof(from);
            ssize_t n=recvfrom(pf[k].fd,buf,sizeof(buf),0,(struct sockaddr*)&from,&fl);
            if(n<0||!same_addr(&from,&target)) continue;
            now=now_ms(); if(path) fs[i].rx_b++; else fs[i].rx_a++;
            if(duplicate_reply(&fs[i],buf,(size_t)n,now)) { fs[i].dup_drop++; continue; }
            if(sendto(listener,buf,(size_t)n,0,(struct sockaddr*)&fs[i].client,sizeof(fs[i].client))>=0) {
                fs[i].tx_client++; fs[i].last_seen=now;
            }
        }
        if(!(pf[0].revents&POLLIN)) continue;
        struct sockaddr_in client; socklen_t cl=sizeof(client);
        ssize_t n=recvfrom(listener,buf,sizeof(buf),0,(struct sockaddr*)&client,&cl);
        if(n<0) { if(errno==EINTR) continue; perror("listener recv"); continue; }
        int i=find_flow(fs,&client);
        if(i<0) {
            for(int j=0;j<MAX_FLOWS;j++) if(!fs[j].active) { i=j; break; }
            if(i<0) { fprintf(stderr,"DROP flow-table-full\n"); continue; }
            if(create_flow(&fs[i],&client,argv[5],af,al,bf,bl,&na,&nb,au,bu,now_ms())) {
                fprintf(stderr,"DROP flow-create: %s\n",strerror(errno)); continue;
            }
            fprintf(stderr,"FLOW_NEW client_port=%u stable_ports=%d/%d\n",ntohs(client.sin_port),fs[i].a_port,fs[i].b_port);
        }
        flow *f=&fs[i]; f->last_seen=now_ms(); f->rx_client++;
        ssize_t sa=sendto(f->a_fd,buf,(size_t)n,0,(struct sockaddr*)&target,sizeof(target)); int ea=errno;
        ssize_t sb=sendto(f->b_fd,buf,(size_t)n,0,(struct sockaddr*)&target,sizeof(target)); int eb=errno;
        if (sa >= 0) f->tx_a++;
        if (sb >= 0) f->tx_b++;
        if(sa<0&&sb<0) fprintf(stderr,"DROP both-path-send-failed A=%s B=%s\n",strerror(ea),strerror(eb));
        else if(sa<0||sb<0) fprintf(stderr,"PATH_DEGRADED A=%s B=%s\n",sa<0?strerror(ea):"ok",sb<0?strerror(eb):"ok");
    }
    for(int i=0;i<MAX_FLOWS;i++) if(fs[i].active) { log_flow(&fs[i],"SHUTDOWN"); close_flow(&fs[i],au,bu); }
    close(listener); return 0;
}
