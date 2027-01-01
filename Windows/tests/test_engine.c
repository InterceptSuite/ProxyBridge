// test_engine.c - the rule engine, linked from the real core sources (no driver is opened, no packet is captured):
//   - a rule's host part: IP entries OR domain entries (names come from the DNS snoop cache), IPv4 and IPv6
//   - ports still AND with hosts, wildcard-process rules, EditRule
//   - the per-rule "also proxy localhost" flag
//   - the main switch: paused = nothing is proxied or blocked for new connections
#include "pb_internal.h"
#include "pbtest.h"

static UINT32 ip4(const char* s) { struct in_addr a; inet_pton(AF_INET, s, &a); return a.S_un.S_addr; }
static RuleAction m4(const char* proc, const char* ip, int port) { UINT32 id = 0; return match_rule(proc, ip4(ip), (UINT16)port, FALSE, &id); }
static RuleAction m6(const char* proc, const char* ip, int port) { UINT8 a[16]; inet_pton(AF_INET6, ip, a); UINT32 id = 0; return match_rule_v6(proc, a, (UINT16)port, FALSE, &id); }

int main(void)
{
    dns_cache_init();
    /* names the DNS tap "learned" */
    dns_cache_store(ip4("140.82.112.3"), "github.com");
    dns_cache_store(ip4("142.250.1.1"), "www.google.com");
    dns_cache_store(ip4("10.9.9.9"), "intranet.corp");
    { UINT8 a6[16]; inet_pton(AF_INET6, "2606:4700::1111", a6); dns_cache_store_v6(a6, "github.com"); }

    /* 1. IP list AND domain list set on one rule: either is enough (it used to need both) */
    UINT32 a = ProxyBridge_AddRule("chrome.exe", "10.*.*.*", "*", "github.com;*.google.com", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(a != 0);
    CHECK(m4("chrome.exe", "10.1.2.3", 443)      == RULE_ACTION_PROXY);    /* IP entry only (name unknown)             */
    CHECK(m4("chrome.exe", "10.9.9.9", 443)      == RULE_ACTION_PROXY);    /* IP entry; name intranet.corp not listed  */
    CHECK(m4("chrome.exe", "140.82.112.3", 443)  == RULE_ACTION_PROXY);    /* domain entry only (public IP)            */
    CHECK(m4("chrome.exe", "142.250.1.1", 80)    == RULE_ACTION_PROXY);    /* wildcard domain entry                    */
    CHECK(m4("chrome.exe", "8.8.8.8", 443)       == RULE_ACTION_DIRECT);   /* neither                                  */
    CHECK(m4("chrome.exe", "93.184.216.34", 443) == RULE_ACTION_DIRECT);   /* unknown name, not in the IP list         */
    CHECK(m4("firefox.exe", "10.1.2.3", 443)     == RULE_ACTION_DIRECT);   /* another process is unaffected            */
    ProxyBridge_DeleteRule(a);

    /* 2. domains only (IP side "*"): an IP-only match must not leak in */
    UINT32 b = ProxyBridge_AddRule("chrome.exe", "*", "*", "github.com", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m4("chrome.exe", "140.82.112.3", 443) == RULE_ACTION_PROXY);
    CHECK(m4("chrome.exe", "142.250.1.1", 443)  == RULE_ACTION_DIRECT);
    CHECK(m4("chrome.exe", "10.1.2.3", 443)     == RULE_ACTION_DIRECT);
    ProxyBridge_DeleteRule(b);

    /* 3. IPs only (domain side "*") */
    UINT32 c = ProxyBridge_AddRule("chrome.exe", "192.168.*.*;10.0.0.1", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m4("chrome.exe", "192.168.4.4", 1)  == RULE_ACTION_PROXY);
    CHECK(m4("chrome.exe", "10.0.0.1", 1)     == RULE_ACTION_PROXY);
    CHECK(m4("chrome.exe", "140.82.112.3", 1) == RULE_ACTION_DIRECT);
    ProxyBridge_DeleteRule(c);

    /* 4. everything wildcard matches every host; ports still AND with hosts */
    UINT32 d = ProxyBridge_AddRule("chrome.exe", "*", "443", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_BLOCK, 0, FALSE);
    CHECK(m4("chrome.exe", "8.8.8.8", 443) == RULE_ACTION_BLOCK);
    CHECK(m4("chrome.exe", "8.8.8.8", 80)  == RULE_ACTION_DIRECT);
    ProxyBridge_DeleteRule(d);
    UINT32 e = ProxyBridge_AddRule("chrome.exe", "10.*.*.*", "443", "github.com", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m4("chrome.exe", "140.82.112.3", 443) == RULE_ACTION_PROXY && m4("chrome.exe", "140.82.112.3", 80) == RULE_ACTION_DIRECT);
    CHECK(m4("chrome.exe", "10.5.5.5", 443)     == RULE_ACTION_PROXY && m4("chrome.exe", "10.5.5.5", 80)      == RULE_ACTION_DIRECT);
    ProxyBridge_DeleteRule(e);

    /* 5. a wildcard-process rule with filters uses the same either-or logic */
    UINT32 f = ProxyBridge_AddRule("*", "10.*.*.*", "*", "github.com", RULE_PROTOCOL_BOTH, RULE_ACTION_BLOCK, 0, FALSE);
    CHECK(m4("anything.exe", "140.82.112.3", 443) == RULE_ACTION_BLOCK);
    CHECK(m4("anything.exe", "10.2.3.4", 443)     == RULE_ACTION_BLOCK);
    CHECK(m4("anything.exe", "8.8.8.8", 443)      == RULE_ACTION_DIRECT);
    ProxyBridge_DeleteRule(f);

    /* 6. IPv6: address entry OR domain entry */
    UINT32 g6 = ProxyBridge_AddRule("chrome.exe", "2001:db8::/32", "*", "github.com", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m6("chrome.exe", "2001:db8::1", 443)     == RULE_ACTION_PROXY);    /* address entry */
    CHECK(m6("chrome.exe", "2606:4700::1111", 443) == RULE_ACTION_PROXY);    /* domain entry (learned AAAA) */
    CHECK(m6("chrome.exe", "2a00:1450::1", 443)    == RULE_ACTION_DIRECT);
    ProxyBridge_DeleteRule(g6);

    /* 7. EditRule works with the new matching */
    UINT32 h = ProxyBridge_AddRule("chrome.exe", "10.*.*.*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m4("chrome.exe", "140.82.112.3", 1) == RULE_ACTION_DIRECT);
    CHECK(ProxyBridge_EditRule(h, "chrome.exe", "10.*.*.*", "*", "github.com", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE));
    CHECK(m4("chrome.exe", "140.82.112.3", 1) == RULE_ACTION_PROXY && m4("chrome.exe", "10.1.1.1", 1) == RULE_ACTION_PROXY);
    ProxyBridge_DeleteRule(h);

    /* 8. per-rule "also proxy localhost": match_rule reports the matched rule's flag */
    UINT32 l1 = ProxyBridge_AddRule("browser.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, TRUE);
    UINT32 l2 = ProxyBridge_AddRule("curl.exe",    "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m4("browser.exe", "127.0.0.1", 8080) == RULE_ACTION_PROXY && g_tl_rule_localhost == TRUE);
    CHECK(m4("curl.exe",    "127.0.0.1", 8080) == RULE_ACTION_PROXY && g_tl_rule_localhost == FALSE);
    CHECK(ProxyBridge_EditRule(l2, "curl.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, TRUE));
    CHECK(m4("curl.exe", "127.0.0.1", 8080) == RULE_ACTION_PROXY && g_tl_rule_localhost == TRUE);
    CHECK(m4("other.exe", "127.0.0.1", 8080) == RULE_ACTION_DIRECT && g_tl_rule_localhost == FALSE);   /* no rule: no flag */
    ProxyBridge_DeleteRule(l1); ProxyBridge_DeleteRule(l2);

    /* 9. main switch: paused = no rule applies to new connections; enabling restores them */
    UINT32 p1 = ProxyBridge_AddRule("chrome.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    UINT32 p2 = ProxyBridge_AddRule("curl.exe",   "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_BLOCK, 0, FALSE);
    CHECK(g_proxy_enabled == TRUE);                                            /* on by default */
    CHECK(m4("chrome.exe", "8.8.8.8", 443) == RULE_ACTION_PROXY && m4("curl.exe", "8.8.8.8", 443) == RULE_ACTION_BLOCK);
    ProxyBridge_SetEnabled(FALSE);
    CHECK(m4("chrome.exe", "8.8.8.8", 443) == RULE_ACTION_DIRECT);             /* proxy rule paused */
    CHECK(m4("curl.exe",   "8.8.8.8", 443) == RULE_ACTION_DIRECT);             /* block rule paused too */
    { UINT8 a6[16] = {0x20, 0x01, 0x0d, 0xb8}; UINT32 idv = 77; CHECK(match_rule_v6("chrome.exe", a6, 443, FALSE, &idv) == RULE_ACTION_DIRECT && idv == 0); }
    ProxyBridge_SetEnabled(FALSE);                                              /* idempotent */
    CHECK(m4("chrome.exe", "8.8.8.8", 443) == RULE_ACTION_DIRECT);
    ProxyBridge_SetEnabled(TRUE);
    CHECK(m4("chrome.exe", "8.8.8.8", 443) == RULE_ACTION_PROXY && m4("curl.exe", "8.8.8.8", 443) == RULE_ACTION_BLOCK);
    ProxyBridge_DeleteRule(p1); ProxyBridge_DeleteRule(p2);

    /* 10. rule list housekeeping: disabled rules are skipped; deleted rules are gone */
    UINT32 x = ProxyBridge_AddRule("zzz.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_BLOCK, 0, FALSE);
    CHECK(m4("zzz.exe", "8.8.8.8", 1) == RULE_ACTION_BLOCK);
    ProxyBridge_DisableRule(x); CHECK(m4("zzz.exe", "8.8.8.8", 1) == RULE_ACTION_DIRECT);
    ProxyBridge_EnableRule(x);  CHECK(m4("zzz.exe", "8.8.8.8", 1) == RULE_ACTION_BLOCK);
    ProxyBridge_DeleteRule(x);  CHECK(m4("zzz.exe", "8.8.8.8", 1) == RULE_ACTION_DIRECT);

    /* the GUI offers 32 proxy servers, so the engine must accept 32 (and refuse a 33rd, not overflow) */
    { UINT32 ids[40]; int got = 0;
      for (int i = 0; i < 40; i++) { ids[i] = ProxyBridge_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", (UINT16)(2000 + i), NULL, NULL, TRUE); if (ids[i]) got++; }
      CHECK(MAX_PROXY_CONFIGS == 32 && got == 32 && ids[31] != 0 && ids[32] == 0);
      for (int i = 0; i < 40; i++) if (ids[i]) ProxyBridge_DeleteProxyConfig(ids[i]);
      CHECK(ProxyBridge_AddProxyConfig(PROXY_TYPE_HTTP, "127.0.0.1", 3000, NULL, NULL, FALSE) != 0);   /* room again after deleting */
    }

    /* a proxy or chain that is gone: its rules go direct, never through another proxy. id 0 still means "the first proxy" */
    { UINT32 only = ProxyBridge_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", 4100, NULL, NULL, TRUE);
      UINT32 gone = ProxyBridge_AddRule("gone.exe",  "*", "*", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, 987654, FALSE);
      UINT32 first = ProxyBridge_AddRule("first.exe", "*", "*", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, 0, FALSE);
      CHECK(only && gone && first);
      CHECK(find_proxy_config(987654) == NULL && find_proxy_config(0) != NULL);                       /* no silent switch to another proxy */
      CHECK(usable_action(RULE_ACTION_PROXY, 987654, FALSE) == RULE_ACTION_DIRECT);
      CHECK(usable_action(RULE_ACTION_PROXY, 0, FALSE) == RULE_ACTION_PROXY && usable_action(RULE_ACTION_PROXY, only, FALSE) == RULE_ACTION_PROXY);
      CHECK(usable_action(RULE_ACTION_BLOCK, 987654, FALSE) == RULE_ACTION_BLOCK);                   /* only PROXY verdicts are touched */
      ProxyBridge_DeleteRule(gone); ProxyBridge_DeleteRule(first); ProxyBridge_DeleteProxyConfig(only);
    }

    /* proxy chains (issue #202): 2 to 6 existing plain proxies, listed by id, in order */
    { UINT32 h1 = ProxyBridge_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", 4001, NULL, NULL, TRUE);
      UINT32 h2 = ProxyBridge_AddProxyConfig(PROXY_TYPE_HTTP,   "127.0.0.1", 4002, NULL, NULL, FALSE);
      char list[64], more[160];
      snprintf(list, sizeof list, "%u,%u", h2, h1);
      UINT32 ch = ProxyBridge_AddProxyConfig(PROXY_TYPE_CHAIN, list, 0, NULL, NULL, FALSE);   /* the port is ignored */
      CHECK(h1 && h2 && ch);
      PROXY_CONFIG* hops[MAX_CHAIN_HOPS];
      CHECK(proxy_route(find_proxy_config(ch), hops) == 2 && hops[0]->config_id == h2 && hops[1]->config_id == h1);   /* the order is kept */
      char d[300]; proxy_describe(find_proxy_config(ch), d, sizeof d);
      CHECK(strncmp(d, "CHAIN 127.0.0.1:4002 > 127.0.0.1:4001", 38) == 0);
      /* what a chain cannot be */
      snprintf(more, sizeof more, "%u", h1);                       CHECK(ProxyBridge_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);   /* one proxy      */
      snprintf(more, sizeof more, "%u,99999", h1);                 CHECK(ProxyBridge_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);   /* unknown proxy  */
      snprintf(more, sizeof more, "%u,%u", h1, ch);                CHECK(ProxyBridge_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);   /* a chain inside */
      snprintf(more, sizeof more, "%u,,%u", h1, h2);               CHECK(ProxyBridge_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);   /* empty entry    */
      snprintf(more, sizeof more, "%u,%u,", h1, h2);               CHECK(ProxyBridge_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);   /* trailing comma */
      snprintf(more, sizeof more, "%u,%u,%u,%u,%u,%u,%u", h1, h2, h1, h2, h1, h2, h1);
      CHECK(ProxyBridge_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);                                                                  /* seven proxies  */
      snprintf(more, sizeof more, "%u,%u,%u,%u,%u,%u", h1, h2, h1, h2, h1, h2);
      UINT32 six = ProxyBridge_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE);
      CHECK(six != 0 && proxy_route(find_proxy_config(six), hops) == 6);                                                                                     /* six is the most */
      /* a chain is edited like a proxy, but never into itself */
      snprintf(more, sizeof more, "%u,%u", h1, ch);                CHECK(!ProxyBridge_EditProxyConfig(ch, PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE));
      snprintf(more, sizeof more, "%u,%u", h1, h2);                CHECK(ProxyBridge_EditProxyConfig(ch, PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) && find_proxy_config(ch)->chain[0] == h1);
      /* TCP rules may use a chain, UDP rules that use one go direct (a chain carries no UDP) */
      UINT32 r = ProxyBridge_AddRule("chain.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, ch, FALSE);
      { UINT32 id = 0;
        CHECK(match_rule("chain.exe", ip4("8.8.8.8"), 443, FALSE, &id) == RULE_ACTION_PROXY && id == ch);
        CHECK(usable_action(RULE_ACTION_PROXY, ch, FALSE) == RULE_ACTION_PROXY);
        CHECK(usable_action(RULE_ACTION_PROXY, ch, TRUE)  == RULE_ACTION_DIRECT);                    /* a chain carries no UDP */
        CHECK(usable_action(RULE_ACTION_PROXY, h1, TRUE)  == RULE_ACTION_PROXY); }                   /* a SOCKS5 proxy does */
      ProxyBridge_DeleteRule(r);
      /* a deleted hop makes the chain unusable: no route, the connection is dropped instead of skipping it */
      ProxyBridge_DeleteProxyConfig(h2);
      CHECK(proxy_route(find_proxy_config(ch), hops) == 0);
      ProxyBridge_DeleteProxyConfig(six); ProxyBridge_DeleteProxyConfig(ch); ProxyBridge_DeleteProxyConfig(h1);
    }

    /* 12. broadcast detection looks at the network, not at a last octet of 255 (issue #332) */
    CHECK(directed_broadcast(ip4("192.168.1.10"), 24) == ip4("192.168.1.255"));
    CHECK(directed_broadcast(ip4("10.20.0.7"), 23)    == ip4("10.20.1.255"));           /* the /23 of the report */
    CHECK(directed_broadcast(ip4("10.20.0.7"), 23)    != ip4("10.20.0.255"));           /* .0.255 is a normal host there */
    CHECK(directed_broadcast(ip4("10.5.5.5"), 8)      == ip4("10.255.255.255"));
    CHECK(directed_broadcast(ip4("192.168.1.130"), 26) == ip4("192.168.1.191"));
    CHECK(directed_broadcast(ip4("10.0.0.1"), 31) == 0 && directed_broadcast(ip4("10.0.0.1"), 32) == 0 && directed_broadcast(ip4("10.0.0.1"), 0) == 0);
    broadcasts_refresh();                                                              /* the real interfaces of this PC */
    CHECK(is_broadcast_or_multicast(ip4("255.255.255.255")) && is_broadcast_or_multicast(ip4("224.0.0.251")) && is_broadcast_or_multicast(ip4("169.254.1.1")));
    CHECK(!is_broadcast_or_multicast(ip4("8.8.8.255")) && !is_broadcast_or_multicast(ip4("8.8.8.254")) && !is_broadcast_or_multicast(ip4("203.0.113.255")));

    return pbtest_done("test_engine");
}
