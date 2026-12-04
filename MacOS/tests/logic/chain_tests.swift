// Proxy chains: which chains are usable, the message the extension gets, and how the command line reads and
// checks them. Compiled as main.swift by run.sh.
import Foundation

var fails = 0
func t(_ name: String, _ ok: Bool) { if !ok { fails += 1; print("FAIL", name) } }

struct P: ProxyEntry {
    var id: String
    var name = ""
    var type = "socks5"
    var host = ""
    var port = 1080
    var username: String? = nil
    var password: String? = nil
    var sendDomain = true
    var chain: [String]? = nil
}
func proxy(_ id: String, _ type: String = "socks5") -> P { P(id: id, type: type, host: "\(id).example.com") }
func chain(_ id: String, _ hops: [String]) -> P { P(id: id, type: "chain", host: "", port: 0, chain: hops) }

let a = proxy("a"), b = proxy("b", "http"), c = proxy("c")

// which chains are usable
t("two proxies", ProxyChain.hops(of: chain("x", ["a", "b"]), in: [a, b])?.map { $0.id } == ["a", "b"])
t("order is kept", ProxyChain.hops(of: chain("x", ["b", "a", "c"]), in: [a, b, c])?.map { $0.id } == ["b", "a", "c"])
t("a proxy can be used twice", ProxyChain.hops(of: chain("x", ["a", "b", "a"]), in: [a, b])?.count == 3)
t("six is the most", ProxyChain.hops(of: chain("x", Array(repeating: "a", count: 6)), in: [a]) != nil)
t("seven is too many", ProxyChain.hops(of: chain("x", Array(repeating: "a", count: 7)), in: [a]) == nil)
t("one is not a chain", ProxyChain.hops(of: chain("x", ["a"]), in: [a]) == nil)
t("none", ProxyChain.hops(of: chain("x", []), in: [a]) == nil && ProxyChain.hops(of: a, in: [a]) == nil)
t("a missing hop", ProxyChain.hops(of: chain("x", ["a", "gone"]), in: [a]) == nil)
t("a chain can't be a hop", ProxyChain.hops(of: chain("x", ["a", "y"]), in: [a, chain("y", ["a", "b"]), b]) == nil)
t("a chain can't contain itself", ProxyChain.hops(of: chain("x", ["a", "x"]), in: [a, chain("x", ["a", "x"])]) == nil)

// deleting a proxy
let losing = ProxyChain.chainsLosing("a", in: [a, b, c, chain("x", ["a", "b", "c"]), chain("y", ["a", "b"]), chain("z", ["b", "c"])])
t("chains that contain the proxy", losing.map { $0.chain.id } == ["x", "y"])
t("what each keeps", losing[0].remaining == ["b", "c"] && losing[1].remaining == ["b"])
t("a proxy twice is dropped everywhere", ProxyChain.chainsLosing("a", in: [chain("x", ["a", "b", "a", "c"])])[0].remaining == ["b", "c"])
t("a proxy in no chain", ProxyChain.chainsLosing("c", in: [a, b, chain("x", ["a", "b"])]).isEmpty)

// the message for the extension
let list = [a, b, chain("x", ["b", "a"]), chain("broken", ["a", "gone"])]
let messages = ProxyChain.messages(list)
t("a broken chain is left out", messages.count == 3 && !messages.contains { ($0["id"] as? String) == "broken" })
let x = messages.first { ($0["id"] as? String) == "x" }
t("chain type and id", x?["proxyType"] as? String == "chain" && x?["id"] as? String == "x")
t("chain hops in order", (x?["chainHops"] as? [[String: Any]])?.compactMap { $0["id"] as? String } == ["b", "a"])
t("chain takes the first hop's address", x?["proxyHost"] as? String == "b.example.com")
t("an ordinary proxy has no hops", messages.first { ($0["id"] as? String) == "a" }?["chainHops"] == nil)
var login = a; login.username = "u"; login.password = "p"; login.sendDomain = false
let m = ProxyChain.messages([login])[0]
t("login and sendDomain are passed", m["proxyUsername"] as? String == "u" && m["proxyPassword"] as? String == "p" && m["sendDomainToProxy"] as? Bool == false)
t("problems name the broken chain", ProxyChain.problems(in: list).count == 1 && ProxyChain.problems(in: list)[0].contains("broken"))
t("no problems without chains", ProxyChain.problems(in: [a, b]).isEmpty)

// the command line
func profile(_ proxiesJSON: String, rules: [[String: Any]] = []) -> CLIProfile {
    let json = "{\"proxyConfigs\": \(proxiesJSON), \"proxyRules\": []}"
    var p = try! CLIProfileLoader.parse(json: Data(json.utf8))
    p.rules = rules
    return p
}
let good = profile("""
[{"id":"a","type":"socks5","host":"a.example.com","port":1080},
 {"id":"b","type":"http","host":"b.example.com","port":8080,"username":"u","password":"p"},
 {"id":"x","type":"chain","host":"","port":0,"chain":["a","b"]}]
""")
t("chain is read", good.proxies.count == 3 && good.proxies[2].chain == ["a", "b"])
t("a good chain has no errors", CLIProfileLoader.errors(for: good).isEmpty)
t("chain label", good.proxies[2].label == "CHAIN of 2" && good.proxies[0].label == "SOCKS5 a.example.com:1080")
t("chain message through the command line", ProxyChain.messages(good.proxies).count == 3)
let bad = profile("""
[{"id":"a","type":"socks5","host":"a.example.com","port":1080},
 {"id":"x","type":"chain","host":"","port":0,"chain":["a"]}]
""")
t("a short chain is an error", CLIProfileLoader.errors(for: bad).contains { $0.contains("chain 'x'") })
t("an unknown type is still an error", !CLIProfileLoader.errors(for: profile("[{\"id\":\"q\",\"type\":\"socks4\",\"host\":\"h\",\"port\":1}]")).isEmpty)

if fails == 0 { print("chain tests: ALL PASS") } else { print("\(fails) failure(s)"); exit(1) }
