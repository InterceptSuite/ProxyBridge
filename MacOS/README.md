# ProxyBridge for macOS

ProxyBridge is a transparent proxy for macOS. It routes the traffic of the applications you choose through SOCKS5 or HTTP proxies, with rules by application, destination and protocol.

<div align="center">
  <a href="https://proxybridge.interceptsuite.com/download/">
    <img src="../img/download-button.svg" alt="Download" height="60">
  </a>
  &nbsp;&nbsp;
  <a href="https://proxybridge.interceptsuite.com/docs/installation-macos/">
    <img src="../img/documentation-button.svg" alt="Documentation" height="60">
  </a>
</div>

Installation, rules, proxy servers, the command line, profiles, troubleshooting and how it works are all in the documentation.

## Screenshots

<p align="center">
  <img src="../img/ProxyBridge-mac.png" alt="Main window" width="800"/>
</p>

<p align="center">
  <img src="../img/proxy-setting-mac.png" alt="Proxy settings" width="600"/>
</p>

<p align="center">
  <img src="../img/proxy-rule-mac.png" alt="Proxy rules" width="800"/>
</p>

<p align="center">
  <img src="../img/proxy-rule2-mac.png" alt="Add or edit a rule" width="600"/>
</p>

## How traffic travels

macOS does not hand ProxyBridge raw packets. Its Network Extension framework gives the ProxyBridge system extension each new outbound connection (a "flow"), and the extension answers for that flow.

```mermaid
flowchart TD
    A["Application opens a socket"] --> B["macOS Network Extension<br/>offers the new flow to the<br/>ProxyBridge system extension"]
    B --> C["TCP: handleNewFlow<br/>UDP: handleNewUDPFlow<br/>(destination, app bundle id, process)"]
    C --> D["Extension checks the rules"]
    D -->|"Direct, or no rule matched"| E["Extension says 'not mine'<br/>macOS sends the traffic normally"]
    D -->|"Block"| F["Extension closes the flow"]
    D -->|"Proxy"| G["Extension opens its own connection<br/>to the proxy and does the handshake<br/>TCP: SOCKS5 or HTTP CONNECT<br/>UDP: SOCKS5 UDP ASSOCIATE"]
    E --> N["Network and destination server"]
    G --> P["Proxy forwards to the destination"]
    G -. "extension relays data between<br/>the flow and the proxy" .-> A
    P -. "reply" .-> G
```

The extension decides once, when the flow starts. Nothing is rewritten: for a proxied flow, the extension is the program's connection and the proxy's client at the same time.

## Building from Source

### Requirements

- macOS 15.0 or later
- Xcode 16.0 or later
- Swift 6.0 or later
- Valid Apple Developer account for code signing

### Build Steps

1. Clone the repository:
   ```bash
   git clone https://github.com/InterceptSuite/ProxyBridge.git
   cd ProxyBridge/MacOS/ProxyBridge
   ```

2. Open the project:
   ```bash
   open ProxyBridge.xcodeproj
   ```

3. Configure code signing in Xcode:
   - Select the ProxyBridge target
   - Go to Signing & Capabilities
   - Select your development team

4. Build the project:
   ```bash
   xcodebuild -project ProxyBridge.xcodeproj -scheme ProxyBridge -configuration Release build
   ```

5. The built application will be in:
   ```
   ~/Library/Developer/Xcode/DerivedData/ProxyBridge-*/Build/Products/Release/ProxyBridge.app
   ```

### Creating an Installer

To create a `.pkg` installer, additional packaging steps are required using `pkgbuild` or a similar tool. See the [packaging documentation](https://developer.apple.com/documentation/xcode/distributing-your-app-for-beta-testing-and-releases) for details.

## License

See the [LICENSE](../LICENSE) file for details.
