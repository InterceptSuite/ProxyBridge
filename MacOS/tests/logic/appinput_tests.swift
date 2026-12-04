// The proxy URL parser and the app pattern helper behind the paste button and the Choose App panel.
// Compiled as main.swift by run.sh.
import Foundation

var fails = 0
func t(_ name: String, _ ok: Bool) { if !ok { fails += 1; print("FAIL", name) } }

func p(_ text: String, _ type: String = "socks5") -> ParsedProxy? { ProxyURL.parse(text, defaultType: type) }

t("socks5 with login", p("socks5://user:pass@127.0.0.1:1080") == ParsedProxy(type: "socks5", host: "127.0.0.1", port: 1080, username: "user", password: "pass"))
t("socks5h is socks5", p("socks5h://proxy.example.com:9050")?.type == "socks5")
t("http without login", p("http://127.0.0.1:7897") == ParsedProxy(type: "http", host: "127.0.0.1", port: 7897, username: "", password: ""))
t("http with login", p("http://user:pass@127.0.0.1:8080") == ParsedProxy(type: "http", host: "127.0.0.1", port: 8080, username: "user", password: "pass"))
t("bare host with login takes the editor type", p("user:pass@127.0.0.1:8080", "http") == ParsedProxy(type: "http", host: "127.0.0.1", port: 8080, username: "user", password: "pass"))
t("scheme is case insensitive", p("SOCKS5://h.example:1")?.type == "socks5")
t("bare host and port takes the type in the editor", p("127.0.0.1:7890", "http")?.type == "http" && p("127.0.0.1:7890", "socks5")?.type == "socks5")
t("bare host keeps the port", p("proxy.local:3128")?.port == 3128)
t("percent encoded login", p("socks5://us%40er:p%3Ass@h.example:1080") == ParsedProxy(type: "socks5", host: "h.example", port: 1080, username: "us@er", password: "p:ss"))
t("ipv6 in brackets", p("socks5://[::1]:1080")?.host == "::1")
t("bare ipv6 in brackets", p("[2001:db8::1]:1080")?.host == "2001:db8::1")
t("surrounding whitespace is ignored", p("  http://h.example:80\n")?.host == "h.example")
t("trailing slash is fine", p("http://h.example:80/")?.port == 80)

t("no port", p("socks5://h.example") == nil)
t("port 0", p("socks5://h.example:0") == nil)
t("port too big", p("socks5://h.example:65536") == nil)
t("https is refused", p("https://h.example:443") == nil)
t("socks4 is refused", p("socks4://h.example:1080") == nil)
t("other schemes are refused", p("ftp://h.example:21") == nil && p("file:///etc/passwd") == nil)
t("a path is refused", p("http://h.example:80/a/b") == nil)
t("a query is refused", p("http://h.example:80/?a=b") == nil)
t("empty", p("") == nil && p("   ") == nil)
t("inner space or newline", p("socks5://h.example :1080") == nil && p("socks5://h.example:1080\nsecond") == nil)
t("control character", p("socks5://h.example:1080\u{0}") == nil)
t("too long", p("socks5://" + String(repeating: "a", count: 3000) + ":1080") == nil)
t("plain text is not a proxy", p("hello world") == nil && p("not a url") == nil)

// patterns for a picked app
t("bundle id and path", AppRulePattern.patterns(bundleId: "com.example.App", path: "/Applications/Example.app") == ["com.example.App", "/Applications/Example.app/*"])
t("no bundle id keeps the path", AppRulePattern.patterns(bundleId: nil, path: "/Applications/Example.app") == ["/Applications/Example.app/*"])
t("bad bundle id is skipped", AppRulePattern.patterns(bundleId: "com.ex;ample", path: "/Applications/Example.app") == ["/Applications/Example.app/*"])
t("a separator in the path is skipped", AppRulePattern.patterns(bundleId: "com.example.App", path: "/Applications/Ex;ample.app") == ["com.example.App"])
t("a comma in the path is skipped", AppRulePattern.patterns(bundleId: "com.example.App", path: "/Applications/Ex,ample.app") == ["com.example.App"])
t("a wildcard in the path is skipped", AppRulePattern.patterns(bundleId: "com.example.App", path: "/Applications/*.app") == ["com.example.App"])
t("helpers covered only with the path", AppRulePattern.coversHelpers(["a", "/A.app/*"]) && !AppRulePattern.coversHelpers(["a"]) && !AppRulePattern.coversHelpers([]))
t("only bundles", AppRulePattern.patterns(bundleId: nil, path: "/usr/bin/curl").isEmpty)
t("a space in the path is fine", AppRulePattern.patterns(bundleId: nil, path: "/Applications/Google Chrome.app") == ["/Applications/Google Chrome.app/*"])
t("a real app has its path", AppRulePattern.patterns(for: URL(fileURLWithPath: "/System/Applications/Calculator.app")).last == "/System/Applications/Calculator.app/*")
t("a real app", !AppRulePattern.patterns(for: URL(fileURLWithPath: "/System/Applications/Calculator.app")).isEmpty)
t("a file is not an app", AppRulePattern.patterns(for: URL(fileURLWithPath: "/usr/bin/curl")).isEmpty)

// merging into the rule
t("star is replaced", AppRulePattern.merge(["a", "/A.app/*"], into: "*") == "a; /A.app/*")
t("empty is replaced", AppRulePattern.merge(["a"], into: "") == "a")
t("existing patterns stay", AppRulePattern.merge(["b"], into: "curl; a") == "curl; a; b")
t("no duplicates, any case", AppRulePattern.merge(["COM.Example.app"], into: "com.example.app") == "com.example.app")
t("separators are normalised", AppRulePattern.merge(["b"], into: "a,  c;;") == "a; c; b")
t("nothing to add keeps star", AppRulePattern.merge([], into: "*") == "*")
t("display name", AppRulePattern.displayName(of: URL(fileURLWithPath: "/Applications/Google Chrome.app")) == "Google Chrome")

if fails == 0 { print("app input tests: ALL PASS") } else { print("\(fails) failure(s)"); exit(1) }
