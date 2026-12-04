import Foundation

// Turns an app picked in the rule editor into process patterns. The main program is matched by its bundle id,
// and everything inside the bundle (Electron helpers, language servers, other embedded programs) by its path.
enum AppRulePattern {
    // ';' and ',' separate patterns and '*' is a wildcard, so a path holding one of them could not be written
    // as a pattern and would match more than the app. Such a path is skipped, the bundle id still covers the app.
    private static let unsafePathCharacters = CharacterSet(charactersIn: ";,*")
    private static let bundleIdCharacters = CharacterSet(
        charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_")

    static func patterns(for appURL: URL) -> [String] {
        guard let path = realPath(of: appURL), path.lowercased().hasSuffix(".app") else { return [] }
        return patterns(bundleId: Bundle(url: URL(fileURLWithPath: path))?.bundleIdentifier, path: path)
    }

    // the path the system reports for the app's programs: links resolved, and /private left as it is, which
    // URL.resolvingSymlinksInPath would strip
    private static func realPath(of url: URL) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        return realpath(url.path, &buffer) == nil ? nil : String(cString: buffer)
    }

    static func patterns(bundleId: String?, path: String) -> [String] {
        var result: [String] = []
        if let id = bundleId, !id.isEmpty, id.unicodeScalars.allSatisfy(bundleIdCharacters.contains) {
            result.append(id)
        }
        if path.hasSuffix(".app"), path.hasPrefix("/"), path.rangeOfCharacter(from: unsafePathCharacters) == nil,
           !path.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) {
            result.append("\(path)/*")
        }
        return result
    }

    // true when the patterns include the bundle path, which is what covers the programs inside the app
    static func coversHelpers(_ patterns: [String]) -> Bool {
        patterns.contains { $0.hasSuffix(".app/*") }
    }

    // Adds the patterns to the rule's process list. An untouched "*" (or an empty list) is replaced, so the rule
    // does not keep matching every program, and a pattern that is already there is not added twice.
    static func merge(_ new: [String], into existing: String) -> String {
        var list = existing.components(separatedBy: CharacterSet(charactersIn: ",;"))
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && $0 != "*" }
        var seen = Set(list.map { $0.lowercased() })
        for pattern in new where seen.insert(pattern.lowercased()).inserted {
            list.append(pattern)
        }
        return list.isEmpty ? existing : list.joined(separator: "; ")
    }

    static func displayName(of appURL: URL) -> String {
        appURL.deletingPathExtension().lastPathComponent
    }
}
