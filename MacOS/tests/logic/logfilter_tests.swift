// Connection log filters (#315): which log entries are kept. Compiled as main.swift by run.sh.
import Foundation

var fails = 0
func t(_ name: String, _ ok: Bool) { if !ok { fails += 1; print("FAIL", name) } }

func keep(_ f: [LogFilter], _ proto: String = "TCP", _ proc: String = "Safari", _ dest: String = "example.com",
          _ port: String = "443", _ proxy: String = "SOCKS5 127.0.0.1:1080") -> Bool {
    LogFilter.passes(f, proto: proto, process: proc, destination: dest, port: port, proxy: proxy)
}
func ex(_ build: (inout LogFilter) -> Void) -> LogFilter { var f = LogFilter(); build(&f); return f }
func inc(_ build: (inout LogFilter) -> Void) -> LogFilter { var f = LogFilter(); f.include = true; build(&f); return f }

t("no filters keep everything", keep([]))
t("an empty exclude hides everything", !keep([LogFilter()]))

// the reporter's case: hide traffic no rule matched, keep what the rules did
let noise = ex { $0.action = LogFilter.noRule }
t("no-rule traffic is hidden", !keep([noise], "TCP", "mDNSResponder", "1.2.3.4", "53", LogFilter.noRule))
t("a DIRECT rule is still logged", keep([noise], "TCP", "curl", "1.2.3.4", "80", "Direct"))
t("proxied traffic is still logged", keep([noise]))
t("blocked traffic is still logged", keep([noise], "TCP", "x", "1.2.3.4", "80", "BLOCK"))

// actions
t("Direct matches both kinds of direct", !keep([ex { $0.action = "Direct" }], "TCP", "a", "b", "1", LogFilter.noRule)
  && !keep([ex { $0.action = "Direct" }], "TCP", "a", "b", "1", "Direct"))
t("Proxy matches a proxy label only", !keep([ex { $0.action = "Proxy" }]) && keep([ex { $0.action = "Proxy" }], "TCP", "a", "b", "1", "Direct"))
t("Block matches BLOCK only", !keep([ex { $0.action = "Block" }], "TCP", "a", "b", "1", "BLOCK") && keep([ex { $0.action = "Block" }]))

// text fields: wildcards, no case
t("process wildcard", !keep([ex { $0.process = "saf*" }]) && keep([ex { $0.process = "chrome*" }]))
t("? matches one character", !keep([ex { $0.port = "44?" }]) && keep([ex { $0.port = "4?" }]))
t("exact text must match whole", keep([ex { $0.destination = "example" }]) && !keep([ex { $0.destination = "EXAMPLE.COM" }]))
t("* matches anything", !keep([ex { $0.destination = "*" }]))
t("all fields of one filter must match", keep([ex { $0.process = "Safari"; $0.port = "80" }]))
t("protocol", !keep([ex { $0.proto = "TCP" }]) && keep([ex { $0.proto = "UDP" }]))

// includes
t("an include keeps only what it matches", keep([inc { $0.process = "Safari" }]) && !keep([inc { $0.process = "curl" }]))
t("any one include is enough", keep([inc { $0.process = "curl" }, inc { $0.port = "443" }]))
t("exclude wins over include", !keep([inc { $0.process = "Safari" }, ex { $0.port = "443" }]))

// the saved form round-trips
let saved = try! JSONEncoder().encode([inc { $0.process = "a*"; $0.action = "Block" }])
t("round trip", (try? JSONDecoder().decode([LogFilter].self, from: saved))?.first?.process == "a*")
// a filter written by hand needs only the fields it uses
let hand = try? JSONDecoder().decode(LogFilter.self, from: Data(#"{"process": "mDNS*"}"#.utf8))
t("hand-written filter loads with defaults", hand?.process == "mDNS*" && hand?.include == false && hand?.action == "All" && hand?.id.isEmpty == false)
t("hand-written filter works", hand.map { !keep([$0], "UDP", "mDNSResponder") } == true)
let upper = try? JSONDecoder().decode(LogFilter.self, from: Data(#"{"action": "BLOCK", "proto": "tcp"}"#.utf8))
t("choices ignore case", upper?.action == "Block" && upper?.proto == "TCP")
t("a BLOCK filter does not hide proxied traffic", upper.map { keep([$0]) } == true)
t("an unknown action is refused", (try? JSONDecoder().decode(LogFilter.self, from: Data(#"{"action": "BLOCKED"}"#.utf8))) == nil)
t("an unknown protocol is refused", (try? JSONDecoder().decode(LogFilter.self, from: Data(#"{"proto": "BOTH"}"#.utf8))) == nil)
t("wrong type is still refused", (try? JSONDecoder().decode(LogFilter.self, from: Data(#"{"include": "yes"}"#.utf8))) == nil)

print(fails == 0 ? "logfilter_tests: all passed" : "logfilter_tests: \(fails) failed")
exit(fails == 0 ? 0 : 1)
