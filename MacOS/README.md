# ProxyBridge for macOS

ProxyBridge is a transparent proxy application for macOS that allows you to route network traffic through HTTP or SOCKS5 proxies with granular control using rules based on application, destination, and protocol.

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Installation](#installation)
- [Configuration](#configuration)
  - [Proxy Settings](#proxy-settings)
  - [Proxy Rules](#proxy-rules)
  - [Exporting and Importing Rules](#exporting-and-importing-rules)
- [Usage](#usage)
  - [Command Line (CLI)](#command-line-cli)
- [Limitations](#limitations)
- [Building from Source](#building-from-source)
- [License](#license)

## Overview

ProxyBridge leverages macOS Network Extension framework to intercept and route network traffic. It provides a GUI application for configuration and uses a system extension to handle traffic routing based on user-defined rules.

<p align="center">
  <img src="../img/ProxyBridge-mac.png" alt="ProxyBridge macOS Main Interface" width="800"/>
  <br/>
  <em>ProxyBridge Main Window</em>
</p>

## Architecture


```
┌─────────────┐
│             │  (1) TCP/UDP packet
│ Application │       ↓
│             │
└─────────────┘
       │
       │
[user mode]───────────────────────────────────────────────────────────────────────
       │
       │  (2) Packet intercepted via Network Extension
       ↓
┌──────────────────────┐
│                      │
│   ProxyBridge        │
│   Extension          │
│   (System Extension) │
│                      │
└──────────────────────┘
       │
       │  (3) Rule matching
       ↓
   ┌───────────────────────────────────────┐
   │                                       │
   │  Match rules:                         │
   │  - Package name (bundle ID)           │
   │  - Destination IP/hostname (TCP only) │
   │  - Destination port (TCP only)        │
   │  - Protocol (TCP/UDP/Both)            │
   │                                       │
   └───────────────────────────────────────┘
       │
       │
       ├──────(4a) Rule matched: PROXY────────────────────────┐
       │                                                       │
       ├──────(4b) Rule matched: DIRECT───────────────────┐   │
       │                                                   │   │
       ├──────(4c) Rule matched: BLOCK──────────┐         │   │
       │                                        │         │   │
       └──────(4d) No rule matched─────────┐   │         │   │
                                           │   │         │   │
                                           ↓   ↓         ↓   ↓
                                       ┌────────────────────────────┐
                                       │  ProxyBridge Network       │
                                       │  Manager                   │
                                       │  (4e) Store original       │
                                       │       dest IP/port         │
                                       │  (4f) Log connection       │
                                       └────────────────────────────┘
                                                     │
                       ┌─────────────────────────────┼─────────────────────┐
                       │                             │                     │
                       │                             │                     │
           (5) BLOCK   │                 (6) DIRECT  │         (7) PROXY   │
               │       │                     │       │             │       │
               ↓       │                     ↓       │             ↓       │
          Connection   │              Pass to OS     │    ┌─────────────────────────┐
            Dropped    │              (Direct)       │    │ Extension creates       │
                       │                     │       │    │ NWTCPConnection or      │
                       │                     ↓       │    │ NWUDPSession to proxy   │
                       │              ┌────────────┐ │    └─────────────────────────┘
                       │              │ Remote     │ │              │
                       │              │ Server     │ │              │
                       │              └────────────┘ │              ↓
                       │                             │    ┌─────────────────────────┐
                       │                             │    │ Proxy Server            │
                       │                             │    │ - HTTP Proxy, or        │
                       │                             │    │ - SOCKS5 Proxy          │
                       │                             │    │                         │
                       │                             │    │ (8) Extension handles   │
                       │                             │    │     proxy handshake &   │
                       │                             │    │     data relay          │
                       │                             │    └─────────────────────────┘
                       │                             │              │
                       │                             │              ↓
                       │                             │    ┌─────────────────────────┐
                       │                             │    │ Remote Server           │
                       │                             │    │ (Final destination)     │
                       │                             │    └─────────────────────────┘
                       │                             │
                       └─────────────────────────────┴─────────────────────────────
                                         │
                                         │  (9) Response flows back through
                                         │      extension to application
                                         ↓
                                   [Application]
```

### Key Components

1. **GUI Application** (User Mode)
   - Configuration interface for proxy settings
   - Rule management (add, delete, enable/disable)
   - Connection log viewer
   - Stored in UserDefaults and shared with extension

2. **Network Extension** (System Extension)
   - Runs as a system extension
   - Intercepts all TCP/UDP traffic system-wide
   - Evaluates traffic against configured rules
   - Routes traffic based on rule actions
   - Creates NWTCPConnection for TCP proxy connections
   - Creates NWUDPSession for SOCKS5 UDP associations
   - Handles proxy protocol handshakes (HTTP CONNECT, SOCKS5)
   - Relays data between application and proxy server
   - Supports both HTTP and SOCKS5 proxies with authentication

3. **Network Manager**
   - Stores original destination details
   - Logs all connection attempts
   - Tracks active connections
   - Handles authentication when credentials provided

### Traffic Flow Details

1. **Application initiates connection** - Any application on the system makes a network request
2. **Network Extension intercepts** - ProxyBridge extension receives the connection request via NETransparentProxyProvider
3. **Rule evaluation** - Extension checks configured rules against:
   - Application bundle identifier (package name)
   - Destination IP/hostname (TCP only)
   - Destination port (TCP only)
   - Protocol (TCP/UDP/Both)
4. **Action execution**:
   - **(4a) PROXY** - Extension creates NWTCPConnection/NWUDPSession to proxy server
   - **(4b) DIRECT** - Allows direct connection bypassing proxy
   - **(4c) BLOCK** - Blocks the connection entirely
   - **(4d) No Match** - Passes to OS (Direct for TCP, logged with "unknown" for UDP)
5. **Logging** - Connection details are logged and sent to GUI
6. **Proxy handling** - For PROXY action, extension handles proxy handshake and relays data
7. **Final destination** - Traffic reaches remote server either directly or through proxy
5. **Logging** - Connection details are logged and visible in the GUI
6. **Proxy handling** - For PROXY action, establishes connection to configured proxy server
7. **Final destination** - Traffic reaches remote server either directly or through proxy

## Installation

1. Download the latest release from the [releases page](https://github.com/InterceptSuite/ProxyBridge/releases)
2. Open the downloaded `.pkg` file
3. Follow the installation wizard
4. Grant System Extension permissions when prompted
5. Launch ProxyBridge from Applications folder

**Note:** ProxyBridge requires system extension permissions. You need to allow the extension in **System Settings → General → Login Items & Extensions → Network Extension** on first launch.


## Configuration

### Proxy Settings

Access proxy settings from **Menu Bar → Proxy → Proxy Settings**.

<p align="center">
  <img src="../img/proxy-setting-mac.png" alt="Proxy Settings Configuration" width="600"/>
  <br/>
  <em>Proxy Settings Window</em>
</p>

#### Supported Proxy Types
- **HTTP** - Standard HTTP/HTTPS proxy
- **SOCKS5** - SOCKS5 proxy with optional UDP support

#### Configuration Fields

| Field | Description | Required | Format |
|-------|-------------|----------|--------|
| Proxy Type | Select HTTP or SOCKS5 | Yes | Dropdown selection |
| Proxy Host | Proxy server IP address, hostname, or domain | Yes | IPv4, IPv6, or domain name |
| Proxy Port | Proxy server port number | Yes | 1-65535 |
| Username | Proxy authentication username | No | Text |
| Password | Proxy authentication password | No | Text |

#### Examples

**HTTP Proxy**
```
Type: HTTP
Host: proxy.example.com
Port: 8080
Username: myuser
Password: mypass
```

**SOCKS5 Proxy**
```
Type: SOCKS5
Host: 127.0.0.1
Port: 1080
Username: (optional)
Password: (optional)
```

#### Proxy Chains

**Add Chain** in Proxy Settings sends traffic through 2 to 6 of your proxies in a row, for example `App -> Proxy A (SOCKS5) -> Proxy B (HTTP) -> destination`. Any mix of SOCKS5 and HTTP proxies works, and the same proxy may appear more than once. A chain is chosen in a rule's action like any other proxy, and it can be the default proxy.

- ProxyBridge connects to the first proxy and asks it to open a connection to the second one, then speaks the second proxy's protocol inside that connection, and so on. Only the last proxy is asked to connect to the real destination. Every proxy needs to be reachable from the one before it, so a later proxy may be an address that only the earlier one can reach.
- Each proxy keeps its own login and its own "Let proxy resolve DNS" setting. The last proxy's setting decides whether the destination is sent as a name or an address.
- A proxy sees the traffic that the app itself does not encrypt, and the first proxy also sees the login of the later ones. The first proxy has to allow CONNECT to the next proxy's address and port.
- Chains carry TCP only. UDP for a rule that uses a chain goes direct, like UDP for an HTTP proxy.
- A chain holds proxies, not other chains. Deleting a proxy removes it from the chains it is in, and a chain left with fewer than 2 proxies is deleted, with its rules set to Direct. A profile that has a broken chain is refused by the command line.
- An interception proxy such as Burp Suite should be the last proxy, not an earlier one: an earlier proxy has to pass the traffic through untouched.

### Proxy Rules

Access proxy rules from **Menu Bar → Proxy → Proxy Rules**.

<p align="center">
  <img src="../img/proxy-rule-mac.png" alt="Proxy Rules Management" width="800"/>
  <br/>
  <em>Proxy Rules Window</em>
</p>

Rules determine how network traffic is handled. Multiple rules can be created, and they are evaluated in order until a match is found. Use the up and down arrows on a rule's row to change its place in the list.

#### Rule Components

| Component | Description | Supports TCP | Supports UDP |
|-----------|-------------|--------------|--------------|
| Package Name | Application bundle identifier | Yes | Yes |
| IP/Hostname | Destination IP address or domain | Yes | Yes* |
| Port | Destination port number | Yes | Yes* |
| Protocol | TCP, UDP, or Both | Yes | Yes |
| Action | PROXY, DIRECT, or BLOCK | Yes | Yes |

**Note:** For UDP, IP, hostname and port rules match the destination the flow started with: the peer of a connected socket (QUIC and most UDP clients), or the destination of the first datagram of a socket that uses `sendto`. The decision is made once per flow, so a socket that later sends to other destinations keeps it. If macOS gives no destination, the rule is matched on the package name alone.

#### Actions

- **PROXY** - Route traffic through the configured proxy server
- **DIRECT** - Allow direct connection bypassing the proxy
- **BLOCK** - Block the connection entirely

#### Rule Management

- **Add Rule** - Create a new rule with specified criteria
- **Choose App...** - In the rule editor, pick one or more `.app` bundles. The rule gets each app's bundle identifier and the path of the bundle (`/Applications/Example.app/*`), so the helper programs inside it, such as Electron helpers, are covered too. The picker only sees the apps you choose, because the app is sandboxed
- **Paste a proxy URL** - In the proxy editor, paste `socks5://user:pass@host:1080`, `http://host:8080` or `host:port` to fill in the type, host, port and login. `https` and `socks4` addresses are refused, because the app speaks plain HTTP CONNECT and SOCKS5 only
- **Enable/Disable** - Toggle rules on/off without deleting them
- **Delete** - Remove rules permanently
- **List All** - View all configured rules and their status

<p align="center">
  <img src="../img/proxy-rule2-mac.png" alt="Add/Edit Proxy Rule" width="600"/>
  <br/>
  <em>Add/Edit Rule Window</em>
</p>

#### Rule Examples

**Block all traffic from specific app**
```
Package Name: com.example.app
IP/Hostname: (empty)
Port: (empty)
Protocol: Both
Action: BLOCK
```

**Route browser through proxy**
```
Package Name: com.google.Chrome
IP/Hostname: (empty)
Port: (empty)
Protocol: TCP
Action: PROXY
```

**Direct connection for specific domain**
```
Package Name: (empty)
IP/Hostname: trusted.example.com
Port: 443
Protocol: TCP
Action: DIRECT
```

**UDP traffic from specific app through SOCKS5**
```
Package Name: com.example.voipapp
IP/Hostname: (ignored for UDP)
Port: (ignored for UDP)
Protocol: UDP
Action: PROXY
```

#### Exporting and Importing Rules

ProxyBridge allows you to export selected rules to a JSON file and import rules from previously exported files.

**Export Rules:**
1. Select one or more rules using the checkboxes
2. Click the **Select All** button to select all rules (optional)
3. Click the **Export** button
4. Choose a location and save the JSON file

**Import Rules:**
1. Click the **Import** button
2. Select a previously exported JSON file
3. Rules will be imported and added to your existing rules

**JSON Format Example:**
```json
[
  {
    "action" : "DIRECT",
    "enabled" : true,
    "processNames" : "curl",
    "protocol" : "BOTH",
    "targetHosts" : "*",
    "targetPorts" : "*"
  }
]
```

## Usage

### Starting ProxyBridge

1. Launch ProxyBridge from Applications
2. The app runs in the menu bar
3. Configure proxy settings and rules as needed
4. Enable the system extension when prompted
5. Traffic will be routed according to your rules

### Viewing Logs

Connection logs are available in the main window, showing:
- Protocol (TCP/UDP)
- Application package name
- Destination IP/hostname
- Destination port
- Action taken (PROXY/DIRECT/BLOCK), and `Direct (no rule)` when no rule matched

**Proxy > Log Filters...** sets Include and Exclude filters (process, destination, port, protocol, action, with `*` and `?` wildcards) that decide which connections are logged at all, so noise does not push the lines you care about out of the log. For example, one Exclude filter with the action `Direct (no rule)` hides the traffic none of your rules matched. **Proxy > Auto Clear Logs** (on by default) keeps the last 500 connections; off, up to 4000 are kept. Both are saved in the profile.

### Menu Bar Controls

- **Proxy Settings** - Configure proxy server details
- **Proxy Rules** - Manage traffic routing rules
- **Help** - Check for updates and about information
- **Quit** - Exit ProxyBridge

### Command Line (CLI)

ProxyBridge can run without a window, like the Windows CLI. There is **no second program**: the CLI is the same executable as the app, started with command line options. Started normally (Finder, Dock) it is the app.

The installer adds a short command, `proxybridge`, so it works from any folder in Terminal:

```bash
proxybridge --list-profiles                     # profiles saved in the app (* = the one the app uses)
proxybridge --profile Default --verbose 2       # run a saved profile, show connections
cat ~/work.pbprofile | proxybridge --profile - --verbose 3   # run a profile exported from the app
proxybridge --update                            # check for updates
proxybridge --version
```

If the command is not found, run the executable directly (it needs no setup): `/Applications/ProxyBridge.app/Contents/MacOS/ProxyBridge --cli --help`.

| Option | |
|--------|---|
| `--profile <name>` | Run a profile saved in the app |
| `--profile -` | Read a profile (`.pbprofile` exported from the app) from standard input |
| `--list-profiles` | List the saved profiles and exit |
| `--verbose <0-3>` | 0 silent (default), 1 log messages, 2 connections, 3 both |
| `--update` | Check for updates |
| `--version`, `-h` / `--help` | Show the version / the help |

It runs in the foreground until you press **Ctrl+C**, which clears the rules and stops the tunnel.

**Things to know**
- **The extension has to be approved once.** The first run asks macOS to activate the system extension and to allow the network configuration, and **waits** until you approve them in *System Settings > Privacy & Security*. After that (or on a Mac where your administrator pre-approved them) it starts without any prompt, and it shares the approval with the app. It cannot be approved over SSH on a Mac nobody has set up yet, the prompt appears on the Mac's screen.
- **Quit the app first.** Only one of the app and the CLI can control the extension at a time, so the CLI refuses to start while the app is running.
- **Profiles are read by name or from standard input**, because the app is sandboxed and can't open arbitrary file paths. A profile exported on Windows uses a different layout and can't be loaded here.
- The app must be installed in `/Applications` (macOS only activates the extension from there). The installer package creates the `proxybridge` command; it is a three-line launcher in `/usr/local/bin`, not another binary.

## Limitations

### Apple Network Extension API Constraints

1. **Package Name vs Process Name**
   - Rules use application bundle identifier (package name), not process name
   - Apple's Network Extension API does not provide access to process names
   - Use `com.example.app` format instead of executable names

2. **UDP Traffic Limitations**
   - macOS tells the extension the destination a UDP flow started with: the peer of a connected socket (as QUIC does), or the first datagram's destination of a socket that uses `sendto`. Rules then match on package name, IP, hostname and port
   - The decision is made once, when the flow starts. A socket that later sends to other destinations keeps it. If macOS gives no destination, the rule matches on the package name alone
   - Apple gives the destination through `handleNewUDPFlow(_:initialRemoteFlowEndpoint:)` (macOS 15 and later)
   - UDP traffic that doesn't match a rule is passed to the OS directly and logged with the destination, or "unknown" when there is none

3. **System Traffic**
   - Some system processes may bypass the extension
   - Critical macOS services are not intercepted for system stability

### Protocol Support

- **TCP** - Full support with all rule matching criteria
- **UDP** - Package name, plus IP, hostname and port of the destination the flow started with (decided once per flow)
- **SOCKS5 UDP** - Supported when rules match and proxy through SOCKS5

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

---

