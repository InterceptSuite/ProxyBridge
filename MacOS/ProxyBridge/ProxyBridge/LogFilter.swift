import Foundation

// connection log filters (#315), the same rules as the windows app: a matching Exclude filter hides an entry, and
// when any Include filter exists one of them must match. they are checked when an entry arrives, so a hidden entry
// never takes a place in the log. saved in the profile, because what is noise depends on that profile's rules
struct LogFilter: Codable, Identifiable, Equatable {
    var id = UUID().uuidString
    var include = false       // false = Exclude
    var process = ""          // empty or * = any. * and ? wildcards, not case sensitive
    var destination = ""      // host name or IP as the log shows it
    var port = ""
    var proto = "All"         // All | TCP | UDP
    var action = "All"        // one of actions

    init() {}

    // every field is optional in a profile, so a filter written by hand loads with the defaults above
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? id
        include = try c.decodeIfPresent(Bool.self, forKey: .include) ?? include
        process = try c.decodeIfPresent(String.self, forKey: .process) ?? process
        destination = try c.decodeIfPresent(String.self, forKey: .destination) ?? destination
        port = try c.decodeIfPresent(String.self, forKey: .port) ?? port
        proto = try Self.known(c.decodeIfPresent(String.self, forKey: .proto), in: Self.protocols) ?? proto
        action = try Self.known(c.decodeIfPresent(String.self, forKey: .action), in: Self.actions) ?? action
    }

    // "block" means Block; a value that is none of the choices makes the filter invalid instead of matching
    // something else (an unknown action would otherwise count as Proxy)
    private static func known(_ value: String?, in choices: [String]) throws -> String? {
        guard let v = value?.trimmingCharacters(in: .whitespaces) else { return nil }
        if let hit = choices.first(where: { $0.caseInsensitiveCompare(v) == .orderedSame }) { return hit }
        throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "'\(v)' is not one of \(choices)"))
    }

    static let protocols = ["All", "TCP", "UDP"]
    // "Direct" is every direct connection, "Direct (no rule)" only the ones no rule matched
    static let actions = ["All", "Proxy", "Direct", "Direct (no rule)", "Block"]
    static let noRule = "Direct (no rule)"   // what the extension logs when no rule matched

    func matches(proto p: String, process proc: String, destination dest: String, port prt: String, proxy: String) -> Bool {
        Self.text(proc, process) && Self.text(dest, destination) && Self.text(prt, port) &&
            (proto == "All" || proto.caseInsensitiveCompare(p) == .orderedSame) && Self.action(proxy, is: action)
    }

    static func passes(_ filters: [LogFilter], proto: String, process: String, destination: String, port: String, proxy: String) -> Bool {
        let hit = { (f: LogFilter) in f.matches(proto: proto, process: process, destination: destination, port: port, proxy: proxy) }
        if filters.contains(where: { !$0.include && hit($0) }) { return false }
        let includes = filters.filter { $0.include }
        return includes.isEmpty || includes.contains(where: hit)
    }

    private static func text(_ value: String, _ pattern: String) -> Bool {
        let p = pattern.trimmingCharacters(in: .whitespaces)
        return p.isEmpty || p == "*" || fnmatch(p, value, FNM_CASEFOLD) == 0
    }

    private static func action(_ proxy: String, is want: String) -> Bool {
        switch want {
        case "All": return true
        case "Block": return proxy == "BLOCK"
        case "Direct": return proxy == "Direct" || proxy == noRule
        case noRule: return proxy == noRule
        default: return proxy != "BLOCK" && proxy != "Direct" && proxy != noRule   // Proxy: a proxy label
        }
    }
}
