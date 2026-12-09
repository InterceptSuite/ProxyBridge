import NetworkExtension
import Network

// The destination of a new UDP flow (macOS 15 and later). Apple hands it over when the flow starts: the peer of
// a connected socket (quic and most udp clients), or the destination of the first datagram of a socket that uses
// sendto (seen on macOS 26). A flow without one (a wildcard endpoint) is matched on the app alone. Kept in its own
// file because `Network` and the older NetworkExtension endpoint types clash on the name NWEndpoint when both
// are imported in the same file.
enum UDPFlowEndpoint {
    // nil when there is no usable destination (wildcard address, port 0, not a host and port)
    static func hostPort(_ endpoint: Network.NWEndpoint) -> (host: String, port: UInt16)? {
        guard case let .hostPort(host, port) = endpoint, port.rawValue != 0 else { return nil }
        switch host {
        case .ipv4(let address):
            return address == IPv4Address.any ? nil : (stripScope("\(address)"), port.rawValue)
        case .ipv6(let address):
            return address == IPv6Address.any ? nil : (stripScope("\(address)"), port.rawValue)
        case .name(let name, _):
            return name.isEmpty ? nil : (name, port.rawValue)
        @unknown default:
            return nil
        }
    }

    // fe80::1%en0 -> fe80::1, the rules and the dns map know addresses without the interface
    private static func stripScope(_ address: String) -> String {
        address.firstIndex(of: "%").map { String(address[..<$0]) } ?? address
    }
}

extension AppProxyProvider: NEAppProxyUDPFlowHandling {
    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint) -> Bool {
        let destination = UDPFlowEndpoint.hostPort(remoteEndpoint)
        return handleUDPFlow(flow, host: destination?.host ?? "", port: destination?.port ?? 0)
    }
}
