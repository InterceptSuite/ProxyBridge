import Foundation

// What the app and the command line both know about a proxy. A chain (issue #202) is a proxy of type "chain"
// that names other proxies by id: the traffic goes through them in that order, and only the last one is
// asked to connect to the real destination. A rule picks a chain like any other proxy.
protocol ProxyEntry {
    var id: String { get }
    var name: String { get }
    var type: String { get }
    var host: String { get }
    var port: Int { get }
    var username: String? { get }
    var password: String? { get }
    var sendDomain: Bool { get }
    var chain: [String]? { get }
}

enum ProxyChain {
    static let type = "chain"
    static let minHops = 2
    static let maxHops = 6   // the extension enforces the same limit

    // the hops of a chain, in order. nil when the chain can't be used: a wrong number of hops, a hop that
    // does not exist, or a hop that is a chain itself (so chains can never loop or nest)
    static func hops<P: ProxyEntry>(of proxy: P, in all: [P]) -> [P]? {
        guard let ids = proxy.chain, (minHops...maxHops).contains(ids.count) else { return nil }
        let hops = ids.compactMap { id in all.first { $0.id == id && $0.type.lowercased() != type } }
        return hops.count == ids.count ? hops : nil
    }

    // the chains that contain this proxy, each with the ids it keeps when the proxy goes. a chain with fewer
    // than minHops left is too short to stay
    static func chainsLosing<P: ProxyEntry>(_ id: String, in all: [P]) -> [(chain: P, remaining: [String])] {
        all.compactMap { chain in
            guard let ids = chain.chain, ids.contains(id) else { return nil }
            return (chain, ids.filter { $0 != id })
        }
    }

    // what is wrong with the chains in this list, one sentence each
    static func problems<P: ProxyEntry>(in all: [P]) -> [String] {
        all.filter { $0.type.lowercased() == type }.compactMap { chain in
            hops(of: chain, in: all) == nil
                ? "the chain '\(chain.name.isEmpty ? chain.id : chain.name)' needs \(minHops) to \(maxHops) proxies that exist and are not chains" : nil
        }
    }

    // the setProxyConfigs message for the extension, one entry per proxy. a chain carries its hops, and a
    // broken chain is left out, so a rule that uses it is reported by the extension instead of half working
    static func messages<P: ProxyEntry>(_ proxies: [P]) -> [[String: Any]] {
        proxies.compactMap { proxy in
            guard proxy.type.lowercased() == type else { return message(for: proxy) }
            guard let hops = hops(of: proxy, in: proxies), let first = hops.first else { return nil }
            var dict = message(for: first)
            dict["id"] = proxy.id
            dict["proxyType"] = type
            dict["chainHops"] = hops.map { message(for: $0) }
            return dict
        }
    }

    private static func message<P: ProxyEntry>(for proxy: P) -> [String: Any] {
        var dict: [String: Any] = ["id": proxy.id, "proxyType": proxy.type, "proxyHost": proxy.host,
                                   "proxyPort": proxy.port, "sendDomainToProxy": proxy.sendDomain]
        if let user = proxy.username { dict["proxyUsername"] = user }
        if let password = proxy.password { dict["proxyPassword"] = password }
        return dict
    }
}
