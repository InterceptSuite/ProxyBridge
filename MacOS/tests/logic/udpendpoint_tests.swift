// The destination of a new UDP flow (UDPFlowEndpoint.swift, macOS 15). Compiled as main.swift by run.sh.
import Foundation
import Network

var fails = 0
func t(_ name: String, _ ok: Bool) { if !ok { fails += 1; print("FAIL", name) } }

func hp(_ e: NWEndpoint) -> String? { UDPFlowEndpoint.hostPort(e).map { "\($0.host):\($0.port)" } }

// connected socket: the peer is known
t("ipv4", hp(.hostPort(host: "160.79.104.5", port: 443)) == "160.79.104.5:443")
t("ipv6", hp(.hostPort(host: "2001:db8::1", port: 443)) == "2001:db8::1:443")
t("ipv6 scope is dropped, rules know no interface", hp(.hostPort(host: "fe80::1%en0", port: 53)) == "fe80::1:53")
t("a host name", hp(.hostPort(host: "example.com", port: 443)) == "example.com:443")

// unconnected socket: no destination yet, the rule is matched on the app alone as before
t("wildcard ipv4", hp(.hostPort(host: "0.0.0.0", port: 443)) == nil)
t("wildcard ipv6", hp(.hostPort(host: "::", port: 443)) == nil)
t("port 0", hp(.hostPort(host: "1.2.3.4", port: 0)) == nil)
t("not a host and port", hp(.unix(path: "/tmp/x")) == nil)

print(fails == 0 ? "udpendpoint_tests: all passed" : "udpendpoint_tests: \(fails) failed")
exit(fails == 0 ? 0 : 1)
