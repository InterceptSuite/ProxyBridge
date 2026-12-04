import Foundation

// A proxy address the user pasted, split into the fields of the proxy editor.
struct ParsedProxy: Equatable {
    let type: String        // "socks5" or "http", the same values the editor uses
    let host: String
    let port: Int
    let username: String
    let password: String
}

enum ProxyURL {
    private static let maxLength = 2048
    // https and socks4 are left out on purpose: the app speaks plain HTTP CONNECT and SOCKS5, so taking
    // those schemes would quietly give a proxy type that can't work
    private static let types = ["socks5": "socks5", "socks5h": "socks5", "http": "http"]

    // Reads socks5://[user:pass@]host:port, http://[user:pass@]host:port or a bare host:port, which gets
    // defaultType. Returns nil for anything else. Only text is read, nothing is resolved or contacted, and the
    // host still goes through the editor's own validation before it can be saved.
    static func parse(_ text: String, defaultType: String) -> ParsedProxy? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= maxLength,
              !trimmed.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) || $0 == " " })
        else { return nil }

        let full = trimmed.contains("://") ? trimmed : "\(defaultType)://\(trimmed)"
        guard let parts = URLComponents(string: full),
              let scheme = parts.scheme?.lowercased(), let type = types[scheme],
              var host = parts.host, let port = parts.port, (1...65535).contains(port),
              parts.path.isEmpty || parts.path == "/", parts.query == nil, parts.fragment == nil
        else { return nil }

        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        guard !host.isEmpty else { return nil }
        return ParsedProxy(type: type, host: host, port: port, username: parts.user ?? "", password: parts.password ?? "")
    }
}
