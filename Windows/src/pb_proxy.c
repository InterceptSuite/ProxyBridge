#include "pb_internal.h"

// Proxy config: config store, lookup helpers, and management/test API.

// Helper: find proxy config by ID. Id 0 means "the first config". Any other id that does not exist (a deleted
// proxy or chain) gives NULL: the rule then goes direct, never through a proxy the user did not choose.
PROXY_CONFIG* find_proxy_config(UINT32 config_id)
{
    for (int i = 0; i < g_proxy_config_count; i++)
    {
        if (g_proxy_configs[i].config_id == config_id)
            return &g_proxy_configs[i];
    }
    if (config_id == 0 && g_proxy_config_count > 0)
        return &g_proxy_configs[0];
    return NULL;
}

// Helper: check if any proxy config is SOCKS5 (needed to decide whether to start UDP relay)
BOOL any_socks5_config(void)
{
    for (int i = 0; i < g_proxy_config_count; i++)
    {
        if (g_proxy_configs[i].type == PROXY_TYPE_SOCKS5 &&
            g_proxy_configs[i].host[0] != '\0' &&
            g_proxy_configs[i].port != 0)
            return TRUE;
    }
    return FALSE;
}

// TRUE if any enabled PROXY rule routes traffic through this proxy config. Used to skip
// proactively establishing UDP ASSOCIATE for configs that no rule uses - otherwise the
// relay wastes time (and can stall on a dead/unreachable host) connecting to proxies that
// will never carry traffic. A rule with proxy_config_id 0 means "first available", which
// could resolve to any config, so its presence marks all configs as potentially used.
BOOL is_proxy_config_referenced(UINT32 config_id)
{
    BOOL referenced = FALSE;
    AcquireSRWLockShared(&g_rules_lock);
    for (PROCESS_RULE *r = rules_list; r != NULL; r = r->next)
    {
        if (!r->enabled || r->action != RULE_ACTION_PROXY)
            continue;
        if (r->proxy_config_id == config_id || r->proxy_config_id == 0)
        {
            referenced = TRUE;
            break;
        }
    }
    ReleaseSRWLockShared(&g_rules_lock);
    return referenced;
}

// A PROXY verdict that cannot be carried out goes direct: the rule's proxy or chain is gone, or the traffic is UDP
// and the proxy carries none (HTTP proxies and chains are TCP only). Other verdicts pass through.
RuleAction usable_action(RuleAction action, UINT32 proxy_config_id, BOOL is_udp)
{
    if (action != RULE_ACTION_PROXY) return action;
    PROXY_CONFIG *cfg = find_proxy_config(proxy_config_id);
    if (cfg == NULL || cfg->host[0] == '\0' || cfg->port == 0) return RULE_ACTION_DIRECT;
    if (is_udp && cfg->type != PROXY_TYPE_SOCKS5) return RULE_ACTION_DIRECT;
    return action;
}

// The config with exactly this id (find_proxy_config treats id 0 as "the first one", a chain hop must not).
static PROXY_CONFIG* config_by_id(UINT32 id)
{
    for (int i = 0; i < g_proxy_config_count; i++)
        if (g_proxy_configs[i].config_id == id) return &g_proxy_configs[i];
    return NULL;
}

// "3,1,2" -> the hop ids. A chain needs 2 to MAX_CHAIN_HOPS hops that exist and are plain proxies (never
// chains), so chains cannot nest or loop.
static BOOL chain_parse(const char *list, UINT32 ids[MAX_CHAIN_HOPS], int *n)
{
    *n = 0;
    for (const char *p = list; *p; )
    {
        char *end;
        unsigned long v = strtoul(p, &end, 10);
        if (end == p || v == 0 || v > 0xFFFFFFFEul || *n >= MAX_CHAIN_HOPS) return FALSE;
        PROXY_CONFIG *h = config_by_id((UINT32)v);
        if (h == NULL || h->type == PROXY_TYPE_CHAIN) return FALSE;
        ids[(*n)++] = (UINT32)v;
        p = end;
        if (*p == ',' && p[1] != '\0') p++;
        else if (*p != '\0') return FALSE;
    }
    return *n >= 2;
}

// The proxies a connection goes through, first hop first. A plain proxy is one hop. 0 = unusable (a hop was
// deleted or edited into a chain): the connection is dropped, never sent around the missing hop.
int proxy_route(const PROXY_CONFIG *cfg, PROXY_CONFIG *hops[MAX_CHAIN_HOPS])
{
    if (cfg->type != PROXY_TYPE_CHAIN)
    {
        if (cfg->host[0] == '\0' || cfg->port == 0) return 0;
        hops[0] = (PROXY_CONFIG*)cfg;
        return 1;
    }
    if (cfg->chain_n < 2 || cfg->chain_n > MAX_CHAIN_HOPS) return 0;
    for (int i = 0; i < cfg->chain_n; i++)
    {
        PROXY_CONFIG *h = config_by_id(cfg->chain[i]);
        if (h == NULL || h->type == PROXY_TYPE_CHAIN || h->host[0] == '\0' || h->port == 0) return 0;
        hops[i] = h;
    }
    return cfg->chain_n;
}

// Tunnels over `s` (already connected to hops[0]) through every hop but the last: hop i is asked to connect to
// hop i+1, with hop i's own credentials. Afterwards `s` talks to the last hop, which the caller asks for the real
// destination. 0 = ok; otherwise *failed is the 1-based number of the hop that could not reach the next one.
int chain_tunnel(SOCKET s, PROXY_CONFIG *const hops[MAX_CHAIN_HOPS], int n, int *failed)
{
    for (int i = 0; i + 1 < n; i++)
    {
        PROXY_CONFIG cur = *hops[i];
        cur.send_domain_to_proxy = FALSE;   // the next proxy is reached by IP: a cached name could make this hop resolve it elsewhere
        const PROXY_CONFIG *next = hops[i + 1];
        UINT32 next_ip = next->resolved_ip ? next->resolved_ip : resolve_hostname(next->host);
        int rc = (next_ip == 0) ? -1
               : cur.type == PROXY_TYPE_SOCKS5 ? socks5_connect(s, next_ip, next->port, &cur)
                                               : http_connect(s, next_ip, next->port, &cur);
        if (rc != 0) { if (failed) *failed = i + 1; return -1; }
    }
    return 0;
}

// "SOCKS5://host:port", "HTTP://host:port" or "CHAIN host:port > host:port" for the connection log.
void proxy_describe(const PROXY_CONFIG *cfg, char *out, size_t cch)
{
    if (cfg->type != PROXY_TYPE_CHAIN)
    {
        snprintf(out, cch, "%s://%s:%u", cfg->type == PROXY_TYPE_HTTP ? "HTTP" : "SOCKS5", cfg->host, (unsigned)cfg->port);
        return;
    }
    PROXY_CONFIG *hops[MAX_CHAIN_HOPS];
    int n = proxy_route(cfg, hops);
    snprintf(out, cch, "CHAIN");
    if (n == 0) { strncat_s(out, cch, " (a proxy is missing)", _TRUNCATE); return; }
    for (int i = 0; i < n; i++)
    {
        char hop[300];
        snprintf(hop, sizeof(hop), "%s%s:%u", i ? " > " : " ", hops[i]->host, (unsigned)hops[i]->port);
        strncat_s(out, cch, hop, _TRUNCATE);
    }
}

// Turns a config into a chain. host/port only hold placeholders so the "has a proxy" checks pass.
static void chain_apply(PROXY_CONFIG *cfg, const UINT32 ids[MAX_CHAIN_HOPS], int n)
{
    cfg->type = PROXY_TYPE_CHAIN;
    memset(cfg->chain, 0, sizeof(cfg->chain));
    memcpy(cfg->chain, ids, n * sizeof(UINT32));
    cfg->chain_n = n;
    strncpy_s(cfg->host, sizeof(cfg->host), "chain", _TRUNCATE);
    cfg->port = 1;
    cfg->resolved_ip = 0;
    cfg->username[0] = cfg->password[0] = '\0';
    cfg->send_domain_to_proxy = FALSE;
}

PROXYBRIDGE_API UINT32 ProxyBridge_AddProxyConfig(ProxyType type, const char* proxy_ip, UINT16 proxy_port, const char* username, const char* password, BOOL send_domain_to_proxy)
{
    UINT32 hop_ids[MAX_CHAIN_HOPS]; int hop_n = 0;
    BOOL chain = (type == PROXY_TYPE_CHAIN);
    if (proxy_ip == NULL || proxy_ip[0] == '\0')
        return 0;
    if (chain ? !chain_parse(proxy_ip, hop_ids, &hop_n) : (proxy_port == 0 || resolve_hostname(proxy_ip) == 0))
        return 0;

    if (g_proxy_config_count >= MAX_PROXY_CONFIGS)
        return 0;

    PROXY_CONFIG *cfg = &g_proxy_configs[g_proxy_config_count];
    memset(cfg, 0, sizeof(PROXY_CONFIG));

    cfg->config_id = g_next_config_id++;
    if (chain)
    {
        chain_apply(cfg, hop_ids, hop_n);
        cfg->udp_tcp_ctrl = cfg->udp_send_sock = INVALID_SOCKET;
        g_proxy_config_count++;
        log_message("Added proxy chain ID %u: %d proxies", cfg->config_id, hop_n);
        return cfg->config_id;
    }
    cfg->type      = (type == PROXY_TYPE_HTTP) ? PROXY_TYPE_HTTP : PROXY_TYPE_SOCKS5;
    cfg->port      = proxy_port;
    cfg->send_domain_to_proxy = send_domain_to_proxy;
    strncpy_s(cfg->host, sizeof(cfg->host), proxy_ip, _TRUNCATE);
    cfg->resolved_ip = resolve_hostname(proxy_ip);
    if (username != NULL) strncpy_s(cfg->username, sizeof(cfg->username), username, _TRUNCATE);
    if (password != NULL) strncpy_s(cfg->password, sizeof(cfg->password), password, _TRUNCATE);
    cfg->udp_tcp_ctrl  = INVALID_SOCKET;
    cfg->udp_send_sock = INVALID_SOCKET;
    cfg->udp_connected = FALSE;

    g_proxy_config_count++;
    log_message("Added proxy config ID %u: %s:%u (type %d)", cfg->config_id, cfg->host, cfg->port, cfg->type);
    return cfg->config_id;
}

PROXYBRIDGE_API BOOL ProxyBridge_EditProxyConfig(UINT32 config_id, ProxyType type, const char* proxy_ip, UINT16 proxy_port, const char* username, const char* password, BOOL send_domain_to_proxy)
{
    UINT32 hop_ids[MAX_CHAIN_HOPS]; int hop_n = 0;
    BOOL chain = (type == PROXY_TYPE_CHAIN);
    if (proxy_ip == NULL || proxy_ip[0] == '\0')
        return FALSE;
    UINT32 resolved = 0;
    if (chain) { if (!chain_parse(proxy_ip, hop_ids, &hop_n)) return FALSE; }
    else
    {
        if (proxy_port == 0) return FALSE;
        resolved = resolve_hostname(proxy_ip);
        if (resolved == 0) return FALSE;
    }

    for (int i = 0; i < g_proxy_config_count; i++)
    {
        PROXY_CONFIG *cfg = &g_proxy_configs[i];
        if (cfg->config_id == config_id)
        {
            // Close any open UDP state before changing config
            if (cfg->udp_tcp_ctrl != INVALID_SOCKET)  { closesocket(cfg->udp_tcp_ctrl);  cfg->udp_tcp_ctrl  = INVALID_SOCKET; }
            if (cfg->udp_send_sock != INVALID_SOCKET) { closesocket(cfg->udp_send_sock); cfg->udp_send_sock = INVALID_SOCKET; }
            cfg->udp_connected = FALSE;

            if (chain)
            {
                for (int k = 0; k < hop_n; k++) if (hop_ids[k] == config_id) return FALSE;   // never a hop of itself
                chain_apply(cfg, hop_ids, hop_n);
                log_message("Edited proxy chain ID %u: %d proxies", config_id, hop_n);
                return TRUE;
            }
            cfg->chain_n = 0;
            cfg->type = (type == PROXY_TYPE_HTTP) ? PROXY_TYPE_HTTP : PROXY_TYPE_SOCKS5;
            cfg->port = proxy_port;
            cfg->send_domain_to_proxy = send_domain_to_proxy;
            strncpy_s(cfg->host, sizeof(cfg->host), proxy_ip, _TRUNCATE);
            cfg->resolved_ip = resolved;
            cfg->username[0] = '\0';
            cfg->password[0] = '\0';
            if (username != NULL) strncpy_s(cfg->username, sizeof(cfg->username), username, _TRUNCATE);
            if (password != NULL) strncpy_s(cfg->password, sizeof(cfg->password), password, _TRUNCATE);

            log_message("Edited proxy config ID %u: %s:%u (type %d)", config_id, cfg->host, cfg->port, cfg->type);
            return TRUE;
        }
    }
    return FALSE;
}

PROXYBRIDGE_API BOOL ProxyBridge_DeleteProxyConfig(UINT32 config_id)
{
    for (int i = 0; i < g_proxy_config_count; i++)
    {
        PROXY_CONFIG *cfg = &g_proxy_configs[i];
        if (cfg->config_id == config_id)
        {
            if (cfg->udp_tcp_ctrl != INVALID_SOCKET)  { closesocket(cfg->udp_tcp_ctrl);  }
            if (cfg->udp_send_sock != INVALID_SOCKET) { closesocket(cfg->udp_send_sock); }

            // Shift remaining entries down
            int remaining = g_proxy_config_count - i - 1;
            if (remaining > 0)
                memmove(&g_proxy_configs[i], &g_proxy_configs[i + 1], remaining * sizeof(PROXY_CONFIG));

            g_proxy_config_count--;
            log_message("Deleted proxy config ID %u", config_id);
            return TRUE;
        }
    }
    return FALSE;
}

PROXYBRIDGE_API int ProxyBridge_TestProxyConfig(UINT32 config_id, const char* target_host, UINT16 target_port, char* result_buffer, size_t buffer_size)
{
    PROXY_CONFIG *cfg = find_proxy_config(config_id);
    if (cfg == NULL)
    {
        if (result_buffer && buffer_size > 0)
            strncpy_s(result_buffer, buffer_size, "No proxy config found", _TRUNCATE);
        return -1;
    }
    if (cfg->type == PROXY_TYPE_CHAIN)
    {
        if (result_buffer && buffer_size > 0)
            strncpy_s(result_buffer, buffer_size, "A proxy chain cannot be tested, test its proxies one by one", _TRUNCATE);
        return -1;
    }

    UINT32 dest_ip = resolve_hostname(target_host);
    if (dest_ip == 0)
    {
        if (result_buffer && buffer_size > 0)
            strncpy_s(result_buffer, buffer_size, "Failed to resolve target host", _TRUNCATE);
        return -1;
    }

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET)
    {
        if (result_buffer && buffer_size > 0)
            strncpy_s(result_buffer, buffer_size, "Failed to create socket", _TRUNCATE);
        return -1;
    }

    // Set timeout
    DWORD timeout = 10000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));

    struct sockaddr_in proxy_addr;
    memset(&proxy_addr, 0, sizeof(proxy_addr));
    proxy_addr.sin_family = AF_INET;
    proxy_addr.sin_port   = htons(cfg->port);
    UINT32 proxy_ip = resolve_hostname(cfg->host);
    if (proxy_ip == 0)
    {
        closesocket(sock);
        if (result_buffer && buffer_size > 0)
            strncpy_s(result_buffer, buffer_size, "Failed to resolve proxy host", _TRUNCATE);
        return -1;
    }
    proxy_addr.sin_addr.s_addr = proxy_ip;

    if (connect(sock, (struct sockaddr*)&proxy_addr, sizeof(proxy_addr)) != 0)
    {
        closesocket(sock);
        if (result_buffer && buffer_size > 0)
            strncpy_s(result_buffer, buffer_size, "Failed to connect to proxy", _TRUNCATE);
        return -1;
    }

    int result;
    if (cfg->type == PROXY_TYPE_SOCKS5)
        result = socks5_connect(sock, dest_ip, target_port, cfg);
    else
        result = http_connect(sock, dest_ip, target_port, cfg);

    closesocket(sock);

    if (result == 0)
    {
        if (result_buffer && buffer_size > 0)
            strncpy_s(result_buffer, buffer_size, "Connection successful", _TRUNCATE);
        return 0;
    }
    else
    {
        if (result_buffer && buffer_size > 0)
            snprintf(result_buffer, buffer_size, "Connection failed (code %d)", result);
        return result;
    }
}

PROXYBRIDGE_API int ProxyBridge_TestProxyConfigEx(UINT32 config_id, const char* target_host, UINT16 target_port,
                                                  ProxyTestLogCallback cb, void* user)
{
    #define TLOG(...) do { if (cb) { char _l[300]; _snprintf_s(_l, sizeof(_l), _TRUNCATE, __VA_ARGS__); cb(_l, user); } } while (0)

    PROXY_CONFIG *cfg = find_proxy_config(config_id);
    if (cfg == NULL) { TLOG("[FAIL] No proxy config found"); return -1; }
    if (cfg->type == PROXY_TYPE_CHAIN) { TLOG("[FAIL] A proxy chain cannot be tested, test its proxies one by one"); return -1; }
    if (target_host == NULL || target_host[0] == '\0') target_host = "www.google.com";
    if (target_port == 0) target_port = 80;

    BOOL is_socks = (cfg->type == PROXY_TYPE_SOCKS5);
    BOOL use_auth = (cfg->username[0] != '\0');

    TLOG("Proxy:    %s:%u", cfg->host, cfg->port);
    TLOG("Protocol: %s", is_socks ? "SOCKS5" : "HTTP");
    TLOG("Auth:     %s", use_auth ? "yes" : "no");
    TLOG("Target:   %s:%u", target_host, target_port);

    UINT32 proxy_ip = resolve_hostname(cfg->host);
    if (proxy_ip == 0) { TLOG(""); TLOG("[FAIL] Could not resolve proxy host '%s'", cfg->host); return -1; }
    struct in_addr pa; pa.s_addr = proxy_ip;
    TLOG("Proxy IP: %s", inet_ntoa(pa));

    int overall = 0;

    // ── Test 1: TCP connection to the proxy server ───────────────────────────
    TLOG("");
    TLOG("Test 1: Connection to the proxy server");
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { TLOG("  [FAIL] Failed to create socket"); return -1; }
    DWORD to = 10000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof(to));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&to, sizeof(to));
    struct sockaddr_in paddr; memset(&paddr, 0, sizeof(paddr));
    paddr.sin_family = AF_INET; paddr.sin_port = htons(cfg->port); paddr.sin_addr.s_addr = proxy_ip;
    ULONGLONG c0 = GetTickCount64();
    if (connect(s, (struct sockaddr*)&paddr, sizeof(paddr)) != 0)
    {
        TLOG("  [FAIL] Could not connect to the proxy server");
        closesocket(s);
        TLOG(""); TLOG("Testing finished: proxy is NOT reachable.");
        return -1;
    }
    ULONGLONG c1 = GetTickCount64();
    ULONGLONG connect_ms = c1 - c0;
    TLOG("  Connection established (%llu ms)", connect_ms);
    TLOG("  Test 1 passed");

    // ── Test 2: Connection through the proxy server ──────────────────────────
    TLOG("");
    TLOG("Test 2: Connection through the proxy server");
    UINT32 dest_ip = resolve_hostname(target_host);
    if (dest_ip == 0)
    {
        TLOG("  [FAIL] Could not resolve target host '%s'", target_host);
        closesocket(s);
        overall = -1;
    }
    else
    {
        ULONGLONG h0 = GetTickCount64();
        int rc = is_socks ? socks5_connect(s, dest_ip, target_port, cfg)
                          : http_connect(s, dest_ip, target_port, cfg);
        ULONGLONG h1 = GetTickCount64();
        if (rc != 0)
        {
            TLOG("  [FAIL] Could not establish a tunnel through the proxy (code %d)", rc);
            if (use_auth) TLOG("  Hint: verify the proxy credentials");
            overall = -1;
        }
        else
        {
            if (use_auth) TLOG("  Authentication was successful");
            TLOG("  Connection to %s:%u established through the proxy (%llu ms)", target_host, target_port, h1 - h0);

            // Try to load a default web page (best-effort; needs a web server on the target).
            char req[256];
            int rn = _snprintf_s(req, sizeof(req), _TRUNCATE,
                                 "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: ProxyBridge-Check\r\nConnection: close\r\n\r\n",
                                 target_host);
            if (rn > 0 && send(s, req, rn, 0) == rn)
            {
                char resp[512]; int got = recv(s, resp, sizeof(resp) - 1, 0);
                if (got > 0)
                {
                    resp[got] = '\0';
                    if (strncmp(resp, "HTTP/", 5) == 0)
                    {
                        char status[64] = {0};
                        const char* nl = strchr(resp, '\r'); size_t sl = nl ? (size_t)(nl - resp) : 0;
                        if (sl > 0 && sl < sizeof(status)) { memcpy(status, resp, sl); status[sl] = 0; }
                        TLOG("  Default web page loaded: %s", status[0] ? status : "HTTP response received");
                    }
                    else TLOG("  Received %d bytes (non-HTTP target)", got);
                }
                else TLOG("  Note: no page data returned (target may not run a web server)");
            }
            TLOG("  Test 2 passed");
        }
    }
    closesocket(s);

    // ── Test 3: Proxy server latency ─────────────────────────────────────────
    TLOG("");
    TLOG("Test 3: Proxy server latency");
    TLOG("  Latency = %llu ms", connect_ms);
    TLOG("  Test 3 passed");

    // ── Test 4: SOCKS5 UDP ASSOCIATE support ─────────────────────────────────
    if (is_socks)
    {
        TLOG("");
        TLOG("Test 4: SOCKS5 UDP ASSOCIATE support");
        SOCKET us = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (us != INVALID_SOCKET)
        {
            setsockopt(us, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof(to));
            setsockopt(us, SOL_SOCKET, SO_SNDTIMEO, (const char*)&to, sizeof(to));
            if (connect(us, (struct sockaddr*)&paddr, sizeof(paddr)) == 0)
            {
                struct sockaddr_in relay; memset(&relay, 0, sizeof(relay));
                int urc = socks5_udp_associate_with_config(us, &relay, cfg);
                if (urc == 0)
                {
                    TLOG("  UDP ASSOCIATE granted; relay = %s:%u", inet_ntoa(relay.sin_addr), ntohs(relay.sin_port));
                    TLOG("  UDP is supported by this proxy");
                }
                else TLOG("  UDP ASSOCIATE refused - this proxy does not support UDP");
            }
            else TLOG("  Could not open a control connection for the UDP test");
            closesocket(us);
        }
    }

    TLOG("");
    TLOG(overall == 0 ? "Testing finished: proxy is ready to work." : "Testing finished with errors.");
    return overall;

    #undef TLOG
}

