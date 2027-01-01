import Foundation

// Whether traffic to this Mac itself (127.0.0.0/8, ::1) is handed to ProxyBridge at all, one switch for TCP and one
// for UDP. App wide, not part of a profile. Off means the extension never sees that traffic, whatever the rules say.
// A rule still needs "Include localhost traffic" to match it. UDP is off by default: macOS can lose a datagram
// whose socket is closed right after sending it while the extension decides, see the macOS docs.
nonisolated enum LocalhostCapture {
    private static let tcpKey = "captureLocalhostTCP"
    private static let udpKey = "captureLocalhostUDP"

    static var tcp: Bool { UserDefaults.standard.object(forKey: tcpKey) as? Bool ?? true }
    static var udp: Bool { UserDefaults.standard.object(forKey: udpKey) as? Bool ?? false }

    static func save(tcp: Bool, udp: Bool) {
        UserDefaults.standard.set(tcp, forKey: tcpKey)
        UserDefaults.standard.set(udp, forKey: udpKey)
    }

    // the provider message that tells the extension the current choice
    static var message: [String: Any] { ["action": "setLocalhostCapture", "tcp": tcp, "udp": udp] }
}
