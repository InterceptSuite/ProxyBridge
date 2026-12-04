// How the extension reads a chain from the message the app sends: the limit of 6 hops and the refusal of
// anything that could nest or loop are enforced here, whatever the app does. Compiled as main.swift by run.sh.
import Foundation

var fails = 0
func t(_ name: String, _ ok: Bool) { if !ok { fails += 1; print("FAIL", name) } }

typealias Stored = AppProxyProvider.StoredProxyConfig

func hop(_ host: String, _ type: String = "socks5") -> [String: Any] {
    ["id": host, "proxyType": type, "proxyHost": host, "proxyPort": 1080]
}
func chain(_ hops: [[String: Any]]) -> [String: Any] {
    ["id": "x", "proxyType": "chain", "proxyHost": "first", "proxyPort": 1080, "chainHops": hops]
}

t("an ordinary proxy", Stored(hop("a"))?.route.count == 1 && Stored(hop("a"))?.hops.isEmpty == true)
t("login and sendDomain", { let s = Stored(["proxyType": "http", "proxyHost": "h", "proxyPort": 1, "proxyUsername": "u", "proxyPassword": "p", "sendDomainToProxy": true]); return s?.username == "u" && s?.password == "p" && s?.sendDomain == true }())
t("missing fields", Stored(["proxyType": "socks5", "proxyHost": "h"]) == nil)

t("two hops", Stored(chain([hop("a"), hop("b", "http")]))?.route.map { $0.host } == ["a", "b"])
t("hop order and types", Stored(chain([hop("a"), hop("b", "http")]))?.route.map { $0.type } == ["socks5", "http"])
t("six hops", Stored(chain((1...6).map { hop("h\($0)") }))?.route.count == 6)
t("seven hops", Stored(chain((1...7).map { hop("h\($0)") })) == nil)
t("one hop", Stored(chain([hop("a")])) == nil)
t("no hops", Stored(chain([])) == nil)
t("no hop list", Stored(["proxyType": "chain", "proxyHost": "h", "proxyPort": 1]) == nil)
t("a chain inside a chain", Stored(chain([hop("a"), chain([hop("b"), hop("c")])])) == nil)
t("a hop that can't be read", Stored(chain([hop("a"), ["proxyType": "socks5"]])) == nil)
t("chain type is case insensitive", Stored(["proxyType": "CHAIN", "proxyHost": "h", "proxyPort": 1, "chainHops": [hop("a"), hop("b")]])?.route.count == 2)

if fails == 0 { print("chain parser tests: ALL PASS") } else { print("\(fails) failure(s)"); exit(1) }
