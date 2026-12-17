# ProxyBridge for Windows

Route any Windows application through SOCKS5 or HTTP proxies without changing the application. Built on the WinDivert driver.

<div align="center">
  <a href="https://proxybridge.interceptsuite.com/download/">
    <img src="../img/download-button.svg" alt="Download" height="60">
  </a>
  &nbsp;&nbsp;
  <a href="https://proxybridge.interceptsuite.com/docs/installation-windows/">
    <img src="../img/documentation-button.svg" alt="Documentation" height="60">
  </a>
</div>

Installation, rules, proxy servers, the command line, profiles, troubleshooting and how it works are all in the documentation.

> **ProxyBridge is a proxy client - it routes your traffic. [InterceptSuite](https://interceptsuite.com/?utm_source=proxybridge) is the MITM SOCKS5 proxy server that lets you inspect it.**
> Point ProxyBridge at InterceptSuite to intercept TCP, UDP, StartTLS, DTLS and TLS traffic from any application. [**Try InterceptSuite →**](https://interceptsuite.com/?utm_source=proxybridge)

## Screenshots

<p align="center">
  <img src="../img/Windows/Proxy-Server.png" alt="Proxy settings" width="600"/>
</p>

<p align="center">
  <img src="../img/Windows/Proxy-Rules.png" alt="Process rules" width="600"/>
</p>

<p align="center">
  <img src="../img/Windows/Connections.png" alt="Connections" width="600"/>
</p>

<p align="center">
  <img src="../img/Windows/Live%20Connection.png" alt="Live connections" width="600"/>
</p>

<p align="center">
  <img src="../img/Windows/Proxy-CLI.png" alt="The command line program running a profile" width="700"/>
</p>

## How a packet travels

ProxyBridge never changes the application. The WinDivert kernel driver hands it each outbound packet, and the engine decides what happens to the packet.

```mermaid
flowchart TD
    A["Application sends a packet<br/>(TCP SYN or UDP datagram)"] --> B["WinDivert.sys driver captures it<br/>before it reaches the network"]
    B --> C["ProxyBridge engine<br/>finds the owning process<br/>and checks the rules"]
    C -->|"Direct, or no rule matched"| D["Packet re-injected unchanged"]
    C -->|"Block"| E["Packet dropped"]
    C -->|"Proxy"| F["Original destination saved<br/>packet rewritten to the local relay<br/>TCP 34010 / UDP 34011"]
    D --> N["Network and destination server"]
    F --> R["Relay accepts the connection<br/>and looks up the original destination"]
    R --> P["Relay opens its own connection<br/>to the proxy and does the handshake<br/>SOCKS5 or HTTP CONNECT<br/>(UDP: SOCKS5 UDP ASSOCIATE)"]
    P --> S["Proxy forwards to the destination"]
    S -. "reply" .-> R
    R -. "original source address restored,<br/>packet re-injected" .-> A
```

Only the first packet of a Direct or Blocked connection is examined; Windows carries the rest. A proxied connection stays in the relay for its whole life.

## Build from Source

### Requirements

- Windows 7 or later (64-bit)
- Administrator privileges (required for WinDivert driver)
- Visual Studio 2019 or later (MSVC - recommended) **or** MinGW-w64 (GCC)
- WinDivert 2.2.2-A or later

### Using the PowerShell Build Script (Recommended)

```powershell
cd Windows
.\compile.ps1
```

The script automatically:
- Locates your Visual Studio installation via `vswhere`
- Compiles `ProxyBridgeCore.dll` (C, MSVC, WinDivert)
- Compiles `ProxyBridge_CLI.exe` (C, MSVC, native)
- Builds `ProxyBridge.exe` (C GUI, MSVC, self-contained)
- Copies all outputs to `Windows\output\`

### Manual Build - DLL (MSVC)

```powershell
# From a Visual Studio Developer Command Prompt
cl /O2 /GL /W4 /D_WIN32_WINNT=0x0601 /DNDEBUG /GS /guard:cf ^
   /I"path\to\windivert\include" ^
   ProxyBridge.c /LD ^
   /link /LTCG /OPT:REF /RELEASE /DYNAMICBASE /NXCOMPAT ^
   WinDivert.lib ws2_32.lib iphlpapi.lib ^
   /OUT:ProxyBridgeCore.dll
```

### Manual Build - DLL (GCC / MinGW-w64)

```powershell
gcc -O2 -Wall -D_WIN32_WINNT=0x0601 -shared ^
    -I"C:\WinDivert-2.2.2-A\include" ^
    ProxyBridge.c ^
    -L"C:\WinDivert-2.2.2-A\x64" -lWinDivert -lws2_32 -liphlpapi ^
    -o ProxyBridgeCore.dll
```

### Manual Build - CLI (MSVC)

```powershell
cl /O2 /W4 /D_WIN32_WINNT=0x0601 /DNDEBUG /GS /guard:cf ^
   cli\main.c ^
   /link /RELEASE /DYNAMICBASE /NXCOMPAT /SUBSYSTEM:CONSOLE ^
   winhttp.lib shell32.lib advapi32.lib ^
   /OUT:ProxyBridge_CLI.exe
```

## InterceptSuite

ProxyBridge routes your traffic through a SOCKS5 or HTTP proxy. **[InterceptSuite](https://interceptsuite.com/?utm_source=proxybridge)** is the MITM SOCKS5 proxy server to pair it with - intercept and analyze TCP, UDP, StartTLS, DTLS, TLS traffic from any application without modifying it.

[**Try InterceptSuite →**](https://interceptsuite.com/?utm_source=proxybridge)

## License

MIT License - See LICENSE file for details
