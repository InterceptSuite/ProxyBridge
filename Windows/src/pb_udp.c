#include "pb_internal.h"

// UDP relay (issue #182). Every proxied app UDP socket gets its own SOCKS5 UDP ASSOCIATE, so the proxy gives it its own
// public port: any peer that reaches that port reaches this socket (P2P, games, voice), and every datagram keeps its
// real destination and sender. The WinDivert thread puts the SOCKS5 UDP header (the real destination) in front of each
// datagram it redirects to LOCAL_UDP_RELAY_PORT and turns the header of each reply back into the sender address, so this
// relay only moves datagrams between an app socket and its association.
// Nothing waits and nothing is queued: a worker keeps one association per proxy ready, and a socket that arrives while
// none is ready rides the proxy's shared association for its whole life (replies are then matched to the address it
// sent to last, the behaviour before #182).

#define UDP_MAX_SESSIONS    512      // sockets with their own association; more still work, on the shared one
#define UDP_SESSION_IDLE_MS 60000
#define UDP_SESS_BUCKETS    1024
#define UDP_POLL_MAX        (2 + 2 * MAX_PROXY_CONFIGS + 2 * UDP_MAX_SESSIONS)

typedef struct { SOCKET ctrl, udp; struct sockaddr_in relay; UINT32 proxy_ip; UINT16 port; } UDP_ASSOC;

typedef struct {
    UINT32 id, gen;                  // proxy config and its version; id 0 = free slot
    UDP_ASSOC shared, spare;         // spare: the next new socket's own association
    SOCKET polled;                   // relay only: the shared socket in the current poll set
    ULONGLONG retry_at; int fails;
} UDP_PROXY;

typedef struct UDP_SESSION {
    UINT16 port; BOOL v6;            // the app socket
    UINT8 app_ip[16];
    UINT32 cfg, gen; DWORD pid;
    UDP_ASSOC a;                     // own association; a.udp == INVALID_SOCKET: rides the shared one
    UINT8 last[22];                  // shared only: header of the last datagram sent, to match the replies
    ULONGLONG seen;
    BOOL dead;
    struct UDP_SESSION *next, *rnext;   // rnext: the list of sessions on a shared association
} UDP_SESSION;

static UDP_PROXY g_up[MAX_PROXY_CONFIGS];
static CRITICAL_SECTION g_up_cs;     // g_up hand-over between the worker (fills empty slots) and the relay (takes, closes)
static HANDLE g_up_wake;
static UDP_SESSION *g_sess[UDP_SESS_BUCKETS], *g_dead, *g_riders;   // relay thread only
static int g_own_n;                  // sessions with their own association
static BOOL g_dirty;
static volatile LONG g_own_ports[2048];

// ---- the SOCKS5 UDP header inside a redirected packet (WinDivert thread) ----

static int hdr_len(BOOL v6) { return v6 ? 22 : 10; }

// Puts the packet's real destination in front of its payload as a SOCKS5 UDP header. FALSE: too big to carry.
BOOL udp_hdr_insert(UINT8 *pkt, UINT *len, PWINDIVERT_IPHDR ip4, PWINDIVERT_IPV6HDR ip6, PWINDIVERT_UDPHDR udp)
{
    UINT h = (UINT)hdr_len(ip4 == NULL), off = (UINT)((UINT8 *)(udp + 1) - pkt);
    UINT8 *pl = pkt + off;
    if (*len < off || *len + h > MAXBUF) return FALSE;
    memmove(pl + h, pl, *len - off);
    pl[0] = pl[1] = pl[2] = 0;
    pl[3] = ip4 ? SOCKS5_ATYP_IPV4 : SOCKS5_ATYP_IPV6;
    if (ip4) { memcpy(pl + 4, &ip4->DstAddr, 4); ip4->Length = htons((UINT16)(ntohs(ip4->Length) + h)); }
    else     { memcpy(pl + 4, ip6->DstAddr, 16); ip6->Length = htons((UINT16)(ntohs(ip6->Length) + h)); }
    memcpy(pl + h - 2, &udp->DstPort, 2);
    udp->Length = htons((UINT16)(ntohs(udp->Length) + h));
    *len += h;
    return TRUE;
}

// The relay's datagram for an app starts with the header of the proxy's reply: its address becomes the packet's source.
BOOL udp_hdr_strip(UINT8 *pkt, UINT *len, PWINDIVERT_IPHDR ip4, PWINDIVERT_IPV6HDR ip6, PWINDIVERT_UDPHDR udp)
{
    UINT h = (UINT)hdr_len(ip4 == NULL), off = (UINT)((UINT8 *)(udp + 1) - pkt);
    UINT8 *pl = pkt + off;
    if (*len < off + h || pl[3] != (ip4 ? SOCKS5_ATYP_IPV4 : SOCKS5_ATYP_IPV6)) return FALSE;
    if (ip4) { memcpy(&ip4->SrcAddr, pl + 4, 4); ip4->Length = htons((UINT16)(ntohs(ip4->Length) - h)); }
    else     { memcpy(ip6->SrcAddr, pl + 4, 16); ip6->Length = htons((UINT16)(ntohs(ip6->Length) - h)); }
    memcpy(&udp->SrcPort, pl + h - 2, 2);
    udp->Length = htons((UINT16)(ntohs(udp->Length) - h));
    memmove(pl, pl + h, *len - off - h);
    *len -= h;
    return TRUE;
}

// Local ports of the associations' UDP sockets: their datagrams to and from the proxy must pass untouched.
BOOL udp_own_port(UINT16 p) { return (g_own_ports[p >> 5] >> (p & 31)) & 1; }
static void own_port(UINT16 p, BOOL on)
{
    if (on) InterlockedOr(&g_own_ports[p >> 5], (LONG)(1u << (p & 31)));
    else    InterlockedAnd(&g_own_ports[p >> 5], (LONG)~(1u << (p & 31)));
}

// ---- associations ----

static void assoc_close(UDP_ASSOC *a)
{
    if (a->udp != INVALID_SOCKET) { closesocket(a->udp); own_port(a->port, FALSE); }
    if (a->ctrl != INVALID_SOCKET) closesocket(a->ctrl);
    a->udp = a->ctrl = INVALID_SOCKET;
}

// Blocking (bounded: 2 s connect + 3 s handshake), so only the worker calls it.
static BOOL assoc_open(const PROXY_CONFIG *cfg, UDP_ASSOC *a)
{
    a->ctrl = a->udp = INVALID_SOCKET;
    UINT32 ip = resolve_hostname(cfg->host);
    SOCKET t = ip ? socket(AF_INET, SOCK_STREAM, 0) : INVALID_SOCKET;
    if (t == INVALID_SOCKET) return FALSE;
    configure_tcp_socket(t, 262144, 3000);
    struct sockaddr_in pa = {0};
    pa.sin_family = AF_INET; pa.sin_addr.s_addr = ip; pa.sin_port = htons(cfg->port);
    if (connect_with_timeout(t, (struct sockaddr *)&pa, sizeof(pa), 2000) == SOCKET_ERROR ||
        socks5_udp_associate_with_config(t, &a->relay, cfg) != 0)
    {
        closesocket(t);
        return FALSE;
    }
    if (a->relay.sin_addr.s_addr == INADDR_ANY) a->relay.sin_addr.s_addr = ip;   // RFC 1928: "the proxy's own address"
    a->proxy_ip = ip;
    // some proxies end an idle control connection after ~60 s, and the association with it
    BOOL on = TRUE; DWORD kb;
    struct tcp_keepalive ka = { 1, 10000, 2000 };
    setsockopt(t, SOL_SOCKET, SO_KEEPALIVE, (const char *)&on, sizeof(on));
    WSAIoctl(t, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), NULL, 0, &kb, NULL, NULL);
    u_long nb = 1;
    ioctlsocket(t, FIONBIO, &nb);   // from now on it is only peeked, to see the proxy close it

    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in la = {0}; int ll = sizeof(la);
    la.sin_family = AF_INET;
    if (u == INVALID_SOCKET || bind(u, (struct sockaddr *)&la, sizeof(la)) || getsockname(u, (struct sockaddr *)&la, &ll))
    {
        if (u != INVALID_SOCKET) closesocket(u);
        closesocket(t);
        return FALSE;
    }
    configure_udp_socket(u, 262144, 0);
    ioctlsocket(u, FIONBIO, &nb);
    a->port = ntohs(la.sin_port);
    own_port(a->port, TRUE);        // before its first datagram reaches WinDivert
    a->ctrl = t; a->udp = u;
    return TRUE;
}

// Reads (and drops) whatever the proxy sent on the control connection, so a chatty proxy cannot keep the poll busy.
static BOOL ctrl_alive(SOCKET s)
{
    char b[64];
    int r = recv(s, b, sizeof(b), 0);
    return r > 0 || (r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
}

static UDP_PROXY *up_find(UINT32 id)
{
    for (int i = 0; i < MAX_PROXY_CONFIGS; i++) if (g_up[i].id == id) return &g_up[i];
    return NULL;
}

// The worker keeps a shared and a spare association ready for every SOCKS5 proxy that a UDP rule uses.
static void worker_fill(const PROXY_CONFIG *c, BOOL spare)
{
    UDP_ASSOC a;
    BOOL got = assoc_open(c, &a), first_fail = FALSE;
    EnterCriticalSection(&g_up_cs);
    UDP_PROXY *p = up_find(c->config_id);
    UDP_ASSOC *slot = (p && p->gen == c->gen) ? (spare ? &p->spare : &p->shared) : NULL;
    if (got && slot && slot->udp == INVALID_SOCKET) { *slot = a; got = FALSE; p->fails = 0; }
    else if (!got && p)
    {
        first_fail = (p->fails++ == 0);
        p->retry_at = GetTickCount64() + (1000ull << (p->fails < 5 ? p->fails : 5));   // 2 s .. 32 s
    }
    LeaveCriticalSection(&g_up_cs);
    if (got) assoc_close(&a);   // the proxy changed meanwhile
    if (first_fail) log_message("[UDP] UDP ASSOCIATE with %s:%d failed, retrying", c->host, c->port);
}

static DWORD WINAPI assoc_worker(LPVOID arg)
{
    (void)arg;
    while (running)
    {
        WaitForSingleObject(g_up_wake, 1000);
        for (int i = 0; i < g_proxy_config_count && running; i++)
        {
            PROXY_CONFIG c = g_proxy_configs[i];   // a copy: the API thread may edit or delete it meanwhile
            if (c.type != PROXY_TYPE_SOCKS5 || !is_proxy_config_used_for_udp(c.config_id)) continue;
            EnterCriticalSection(&g_up_cs);
            UDP_PROXY *p = up_find(c.config_id);
            if (!p && (p = up_find(0)) != NULL)
            {
                memset(p, 0, sizeof(*p));
                p->id = c.config_id; p->gen = c.gen;
                p->shared.ctrl = p->shared.udp = p->spare.ctrl = p->spare.udp = p->polled = INVALID_SOCKET;
            }
            BOOL go = p && p->gen == c.gen && GetTickCount64() >= p->retry_at;
            BOOL sh = go && p->shared.udp == INVALID_SOCKET, sp = go && p->spare.udp == INVALID_SOCKET;
            LeaveCriticalSection(&g_up_cs);
            if (sh) worker_fill(&c, FALSE);
            if (sp) worker_fill(&c, TRUE);
        }
    }
    return 0;
}

// ---- sessions (relay thread only) ----

static UDP_SESSION **sess_bucket(UINT16 port, BOOL v6) { return &g_sess[(port * 2u + (v6 ? 1 : 0)) % UDP_SESS_BUCKETS]; }

static UDP_SESSION *sess_find(UINT16 port, BOOL v6)
{
    for (UDP_SESSION *s = *sess_bucket(port, v6); s; s = s->next) if (s->port == port && s->v6 == v6) return s;
    return NULL;
}

static void sess_close(UDP_SESSION *s)
{
    UDP_SESSION **pp = sess_bucket(s->port, s->v6);
    while (*pp != s) pp = &(*pp)->next;
    *pp = s->next;
    if (s->a.udp != INVALID_SOCKET) g_own_n--;
    else { for (pp = &g_riders; *pp != s; pp = &(*pp)->rnext) {} *pp = s->rnext; }
    assoc_close(&s->a);
    s->dead = TRUE;
    s->next = g_dead; g_dead = s;    // freed when the poll set is rebuilt: it may still have entries in this round
    g_dirty = TRUE;
}

static UDP_SESSION *sess_new(UINT16 port, BOOL v6, const PROXY_CONFIG *c, DWORD pid, const UINT8 app_ip[16])
{
    UDP_SESSION *s = (UDP_SESSION *)calloc(1, sizeof(*s));
    if (s == NULL) return NULL;
    s->port = port; s->v6 = v6; s->cfg = c->config_id; s->gen = c->gen; s->pid = pid;
    memcpy(s->app_ip, app_ip, 16);
    s->a.ctrl = s->a.udp = INVALID_SOCKET;
    if (g_own_n < UDP_MAX_SESSIONS)
    {
        EnterCriticalSection(&g_up_cs);
        UDP_PROXY *p = up_find(s->cfg);
        if (p && p->gen == s->gen && p->spare.udp != INVALID_SOCKET)
        {
            s->a = p->spare;
            p->spare.ctrl = p->spare.udp = INVALID_SOCKET;
        }
        LeaveCriticalSection(&g_up_cs);
        SetEvent(g_up_wake);   // refill the spare
        if (s->a.udp != INVALID_SOCKET && !ctrl_alive(s->a.ctrl)) assoc_close(&s->a);   // the proxy dropped the idle spare
        if (s->a.udp != INVALID_SOCKET) g_own_n++;
    }
    if (s->a.udp == INVALID_SOCKET) { s->rnext = g_riders; g_riders = s; }
    UDP_SESSION **b = sess_bucket(port, v6);
    s->next = *b; *b = s;
    g_dirty = TRUE;
    return s;
}

// The proxy's shared association, copied under the lock (the worker may be filling the slot).
static BOOL shared_of(UINT32 cfg, UDP_ASSOC *out)
{
    EnterCriticalSection(&g_up_cs);
    UDP_PROXY *p = up_find(cfg);
    BOOL ok = p && p->shared.udp != INVALID_SOCKET;
    if (ok) { *out = p->shared; if (p->polled != p->shared.udp) g_dirty = TRUE; }   // poll its replies from now on
    LeaveCriticalSection(&g_up_cs);
    return ok;
}

// A datagram from an app socket, already carrying the SOCKS5 header of its real destination.
static void from_app(BOOL v6, UINT16 port, UINT8 *buf, int n)
{
    int h = hdr_len(v6);
    if (n < h || buf[3] != (v6 ? SOCKS5_ATYP_IPV6 : SOCKS5_ATYP_IPV4)) return;
    UINT32 cfg_id = 0; DWORD pid = 0; UINT8 app[16] = {0};
    BOOL known = udp_flow_get(port, v6, (UINT32)(n - h), 0, &cfg_id, &pid, app);
    PROXY_CONFIG *c = known ? find_proxy_config(cfg_id) : NULL;
    UDP_SESSION *s = sess_find(port, v6);
    // the flow now goes to another proxy, or the port belongs to another program: start over
    if (s && c && (c->config_id != s->cfg || pid != s->pid)) { sess_close(s); s = NULL; }
    if (s == NULL && c && c->type == PROXY_TYPE_SOCKS5) s = sess_new(port, v6, c, pid, app);
    if (s == NULL) return;
    s->seen = GetTickCount64();
    UDP_ASSOC sh, *a = &s->a;
    if (a->udp == INVALID_SOCKET)
    {
        if (!shared_of(s->cfg, &sh)) { SetEvent(g_up_wake); return; }   // the proxy cannot be reached at all right now
        a = &sh;
        memcpy(s->last, buf, h);
    }
    sendto(a->udp, (char *)buf, n, 0, (struct sockaddr *)&a->relay, sizeof(a->relay));
}

// A datagram from the proxy for this app socket: passed on with its header, which names the real sender.
static void to_app(UDP_SESSION *s, UINT8 *buf, int n)
{
    int h = hdr_len(s->v6);
    if (n < h || buf[2] != 0 || buf[3] != (s->v6 ? SOCKS5_ATYP_IPV6 : SOCKS5_ATYP_IPV4)) return;   // fragment, name, other family
    s->seen = GetTickCount64();
    udp_flow_get(s->port, s->v6, 0, (UINT32)(n - h), NULL, NULL, NULL);
    if (s->v6)
    {
        struct sockaddr_in6 t = {0};
        t.sin6_family = AF_INET6; memcpy(&t.sin6_addr, s->app_ip, 16); t.sin6_port = htons(s->port);
        sendto(udp_relay_socket6, (char *)buf, n, 0, (struct sockaddr *)&t, sizeof(t));
    }
    else
    {
        struct sockaddr_in t = {0};
        t.sin_family = AF_INET; memcpy(&t.sin_addr, s->app_ip, 4); t.sin_port = htons(s->port);
        sendto(udp_relay_socket, (char *)buf, n, 0, (struct sockaddr *)&t, sizeof(t));
    }
}

// A reply on a shared association: it belongs to the socket that sent to that address last.
static void shared_to_app(UINT32 cfg, UINT8 *buf, int n)
{
    if (n < 4 || (buf[3] != SOCKS5_ATYP_IPV4 && buf[3] != SOCKS5_ATYP_IPV6)) return;
    int h = hdr_len(buf[3] == SOCKS5_ATYP_IPV6);
    if (n < h) return;
    UDP_SESSION *best = NULL;
    for (UDP_SESSION *s = g_riders; s; s = s->rnext)
        if (s->cfg == cfg && s->last[3] == buf[3] &&
            memcmp(s->last + 4, buf + 4, h - 4) == 0 && (!best || s->seen > best->seen))
            best = s;
    if (best) to_app(best, buf, n);
}

// ---- the relay loop ----

enum { K_APP4, K_APP6, K_SH_UDP, K_SH_CTRL, K_S_UDP, K_S_CTRL };
static WSAPOLLFD g_pfd[UDP_POLL_MAX];
static void *g_pown[UDP_POLL_MAX];
static BYTE g_pkind[UDP_POLL_MAX];

static int poll_build(void)
{
    int n = 0;
#define ADD(sock, kind, own) if ((sock) != INVALID_SOCKET) { g_pfd[n].fd = (sock); g_pfd[n].events = POLLRDNORM; g_pfd[n].revents = 0; g_pkind[n] = (kind); g_pown[n++] = (own); }
    ADD(udp_relay_socket, K_APP4, NULL);
    ADD(udp_relay_socket6, K_APP6, NULL);
    EnterCriticalSection(&g_up_cs);
    for (int i = 0; i < MAX_PROXY_CONFIGS; i++)
    {
        UDP_PROXY *p = &g_up[i];
        if (!p->id) continue;
        p->polled = p->shared.udp;
        ADD(p->shared.udp, K_SH_UDP, p);
        ADD(p->shared.ctrl, K_SH_CTRL, p);
    }
    LeaveCriticalSection(&g_up_cs);
    for (int b = 0; b < UDP_SESS_BUCKETS; b++)
        for (UDP_SESSION *s = g_sess[b]; s; s = s->next)
        {
            ADD(s->a.udp, K_S_UDP, s);
            ADD(s->a.ctrl, K_S_CTRL, s);
        }
#undef ADD
    while (g_dead) { UDP_SESSION *d = g_dead; g_dead = d->next; free(d); }
    g_dirty = FALSE;
    return n;
}

// Once a second: drop the associations of proxies that were deleted, edited or are no longer used for UDP, and idle sessions.
static void housekeep(void)
{
    ULONGLONG now = GetTickCount64();
    EnterCriticalSection(&g_up_cs);
    for (int i = 0; i < MAX_PROXY_CONFIGS; i++)
    {
        UDP_PROXY *p = &g_up[i];
        if (!p->id) continue;
        PROXY_CONFIG *c = find_proxy_config(p->id);
        if (c && c->type == PROXY_TYPE_SOCKS5 && c->gen == p->gen && is_proxy_config_used_for_udp(p->id)) continue;
        assoc_close(&p->shared); assoc_close(&p->spare);
        p->id = 0;
        g_dirty = TRUE;
    }
    LeaveCriticalSection(&g_up_cs);
    for (int b = 0; b < UDP_SESS_BUCKETS; b++)
        for (UDP_SESSION *s = g_sess[b], *nx; s; s = nx)
        {
            nx = s->next;
            PROXY_CONFIG *c = find_proxy_config(s->cfg);
            if (!c || c->gen != s->gen || now - s->seen > UDP_SESSION_IDLE_MS) sess_close(s);
        }
}

static SOCKET relay_socket(int family)
{
    SOCKET s = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return s;
    int on = 1; u_long nb = 1;
    if (family == AF_INET6) setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&on, sizeof(on));
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&on, sizeof(on));
    configure_udp_socket(s, 262144, 0);
    ioctlsocket(s, FIONBIO, &nb);
    // any address: WinDivert swaps the addresses of redirected datagrams, so they arrive at the machine's real address
    struct sockaddr_in a4 = {0}; struct sockaddr_in6 a6 = {0};
    a4.sin_family = AF_INET; a4.sin_port = htons(LOCAL_UDP_RELAY_PORT);
    a6.sin6_family = AF_INET6; a6.sin6_port = htons(LOCAL_UDP_RELAY_PORT);
    if (bind(s, family == AF_INET ? (struct sockaddr *)&a4 : (struct sockaddr *)&a6,
             family == AF_INET ? sizeof(a4) : sizeof(a6)) == SOCKET_ERROR)
    {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

DWORD WINAPI udp_relay_server(LPVOID arg)
{
    (void)arg;
    static UINT8 buf[MAXBUF];
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
    udp_relay_socket = relay_socket(AF_INET);
    if (udp_relay_socket == INVALID_SOCKET) { WSACleanup(); return 1; }
    udp_relay_socket6 = relay_socket(AF_INET6);

    InitializeCriticalSection(&g_up_cs);
    g_up_wake = CreateEventW(NULL, FALSE, TRUE, NULL);
    for (int i = 0; i < MAX_PROXY_CONFIGS; i++) { g_up[i].id = 0; g_up[i].shared.udp = g_up[i].shared.ctrl = g_up[i].spare.udp = g_up[i].spare.ctrl = INVALID_SOCKET; }
    HANDLE worker = CreateThread(NULL, 0, assoc_worker, NULL, 0, NULL);
    log_message("UDP relay listening on port %d", LOCAL_UDP_RELAY_PORT);

    // Datagrams that arrive before the first associations exist wait in the socket buffer instead of being dropped:
    // give the worker up to 2 s to connect every proxy a UDP rule uses (one that already failed is not waited for).
    for (int t = 0; t < 40 && running; t++)
    {
        BOOL ready = TRUE;
        for (int i = 0; i < g_proxy_config_count && ready; i++)
        {
            PROXY_CONFIG *c = &g_proxy_configs[i];
            if (c->type != PROXY_TYPE_SOCKS5 || !is_proxy_config_used_for_udp(c->config_id)) continue;
            EnterCriticalSection(&g_up_cs);
            UDP_PROXY *p = up_find(c->config_id);
            ready = p && (p->shared.udp != INVALID_SOCKET || p->fails > 0);
            LeaveCriticalSection(&g_up_cs);
        }
        if (ready) break;
        Sleep(50);
    }

    int n = 0;
    ULONGLONG next_hk = 0;
    g_dirty = TRUE;
    while (running)
    {
        if (g_dirty) n = poll_build();
        int r = WSAPoll(g_pfd, (ULONG)n, 1000);
        if (GetTickCount64() >= next_hk) { housekeep(); next_hk = GetTickCount64() + 1000; }
        for (int i = 0; r > 0 && i < n; i++)
        {
            if (!g_pfd[i].revents) continue;
            UDP_SESSION *s = (UDP_SESSION *)g_pown[i];
            UDP_PROXY *p = (UDP_PROXY *)g_pown[i];
            switch (g_pkind[i])
            {
            case K_APP4: case K_APP6:
                for (int k = 0; k < 64; k++)   // drain, bounded so one busy socket cannot starve the rest
                {
                    struct sockaddr_storage f; int fl = sizeof(f);
                    int got = recvfrom(g_pfd[i].fd, (char *)buf, MAXBUF, 0, (struct sockaddr *)&f, &fl);
                    if (got == SOCKET_ERROR) break;
                    UINT16 port = ntohs(g_pkind[i] == K_APP6 ? ((struct sockaddr_in6 *)&f)->sin6_port : ((struct sockaddr_in *)&f)->sin_port);
                    from_app(g_pkind[i] == K_APP6, port, buf, got);
                }
                break;
            case K_S_UDP: case K_SH_UDP:
            {
                UDP_ASSOC a;
                if (g_pkind[i] == K_S_UDP) { if (s->dead) break; a = s->a; }
                else if (!shared_of(p->id, &a) || a.udp != g_pfd[i].fd) break;   // replaced since the poll
                for (int k = 0; k < 64; k++)
                {
                    struct sockaddr_in f; int fl = sizeof(f);
                    int got = recvfrom(a.udp, (char *)buf, MAXBUF, 0, (struct sockaddr *)&f, &fl);
                    if (got == SOCKET_ERROR) break;
                    // only the proxy may speak for a peer
                    if (f.sin_addr.s_addr != a.relay.sin_addr.s_addr && f.sin_addr.s_addr != a.proxy_ip) continue;
                    if (g_pkind[i] == K_S_UDP) { if (s->dead) break; to_app(s, buf, got); }
                    else shared_to_app(p->id, buf, got);
                }
                break;
            }
            case K_S_CTRL:
                if (!s->dead && !ctrl_alive(s->a.ctrl)) sess_close(s);   // the proxy ended the association
                break;
            case K_SH_CTRL:
                EnterCriticalSection(&g_up_cs);
                if (p->id && p->shared.ctrl == g_pfd[i].fd && !ctrl_alive(p->shared.ctrl))
                {
                    assoc_close(&p->shared);
                    g_dirty = TRUE;
                    SetEvent(g_up_wake);
                }
                LeaveCriticalSection(&g_up_cs);
                break;
            }
        }
    }

    SetEvent(g_up_wake);
    if (worker) { WaitForSingleObject(worker, 8000); CloseHandle(worker); }   // its calls are bounded (~5 s)
    for (int b = 0; b < UDP_SESS_BUCKETS; b++) while (g_sess[b]) sess_close(g_sess[b]);
    while (g_dead) { UDP_SESSION *d = g_dead; g_dead = d->next; free(d); }
    for (int i = 0; i < MAX_PROXY_CONFIGS; i++) { assoc_close(&g_up[i].shared); assoc_close(&g_up[i].spare); g_up[i].id = 0; }
    DeleteCriticalSection(&g_up_cs);
    CloseHandle(g_up_wake);
    closesocket(udp_relay_socket); udp_relay_socket = INVALID_SOCKET;
    if (udp_relay_socket6 != INVALID_SOCKET) { closesocket(udp_relay_socket6); udp_relay_socket6 = INVALID_SOCKET; }
    WSACleanup();
    return 0;
}
