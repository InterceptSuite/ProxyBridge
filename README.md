# ProxyBridge

<p align="center">
  <img src="img/logo.png" alt="ProxyBridge Logo" width="300" />
</p>

<p align="center">
  <a href="https://github.com/InterceptSuite/ProxyBridge/actions/workflows/build-windows.yml"><img src="https://github.com/InterceptSuite/ProxyBridge/actions/workflows/build-windows.yml/badge.svg" alt="Build Windows" /></a>
  <a href="https://github.com/InterceptSuite/ProxyBridge/actions/workflows/build-mac.yml"><img src="https://github.com/InterceptSuite/ProxyBridge/actions/workflows/build-mac.yml/badge.svg" alt="Build macOS" /></a>
  <a href="https://github.com/InterceptSuite/ProxyBridge/actions/workflows/build-linux.yml"><img src="https://github.com/InterceptSuite/ProxyBridge/actions/workflows/build-linux.yml/badge.svg" alt="Build Linux" /></a>
  <a href="https://github.com/InterceptSuite/ProxyBridge/actions/workflows/build-ios.yml"><img src="https://github.com/InterceptSuite/ProxyBridge/actions/workflows/build-ios.yml/badge.svg" alt="Build iOS" /></a>
  <a href="https://github.com/InterceptSuite/ProxyBridge/actions/workflows/build-android.yml"><img src="https://github.com/InterceptSuite/ProxyBridge/actions/workflows/build-android.yml/badge.svg" alt="Build Android" /></a>
  <a href="https://github.com/InterceptSuite/ProxyBridge/releases"><img src="https://img.shields.io/github/downloads/InterceptSuite/ProxyBridge/total?style=flat-square&logo=github&color=blue" alt="Total Downloads" /></a>
  
</p>

<p align="center">
  <a href="https://trendshift.io/repositories/19916?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-19916" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/19916/daily?language=C" alt="InterceptSuite%2FProxyBridge | Trendshift" width="250" height="55"/></a>
  &nbsp;
  <a href="https://trendshift.io/repositories/19916?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-19916" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/19916/monthly?language=C" alt="InterceptSuite%2FProxyBridge | Trendshift" width="250" height="55"/></a>
  &nbsp;
  <a href="https://trendshift.io/repositories/19916?utm_source=repository-badge&amp;utm_medium=badge&amp;utm_campaign=badge-repository-19916" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/repositories/19916" alt="InterceptSuite%2FProxyBridge | Trendshift" width="250" height="55"/></a>
</p>

ProxyBridge is a free, open-source proxy client (Proxifier alternative) for **Windows**, **macOS**, **Linux**, **iOS** and **Android**. It forces the applications you choose to use a SOCKS5 or HTTP proxy for their TCP and UDP traffic, even apps with no proxy settings or that ignore them, with no changes to the app.

> [!TIP]
> **ProxyBridge routes your traffic - [InterceptSuite](https://interceptsuite.com/?utm_source=proxybridge) lets you see inside it.**
> Full MITM proxy with SSL/TLS inspection, live request editing, scripting, and support for TCP, UDP, StartTLS, DTLS, QUIC and more. Built by the same team. [**Try InterceptSuite →**](https://interceptsuite.com/?utm_source=proxybridge)

## Table of Contents

- [Sponsors](#sponsors)
- [Download](#download)
- [Features](#features)
- [Screenshots](#screenshots)
- [Inspect redirected traffic with InterceptSuite](#inspect-redirected-traffic-with-interceptsuite)
- [License](#license)
- [Author](#author)
- [Credits](#credits)

<p align="center">
  <strong>💖 Support ProxyBridge Development</strong><br/>
  <em>If you find ProxyBridge useful, consider sponsoring to support ongoing development and new features!</em><br/><br/>
  <a href="https://github.com/sponsors/InterceptSuite">
    <img src="https://img.shields.io/static/v1?label=Sponsor&message=%E2%9D%A4&logo=GitHub&color=%23fe8e86" alt="Sponsor InterceptSuite" width="230" height="50">
  </a>
</p>

## Sponsors

<p align="center">
  <a href="https://mangoproxy.com/prod-isp-static/?utm_source=interceptsuite&amp;utm_medium=partner&amp;utm_campaign=interceptsuite_github">
    <img src="img/sponsors/mangoproxy.png" alt="MangoProxy - Premium Proxies. Limitless Possibilities." width="800">
  </a>
</p>

**[MangoProxy](https://mangoproxy.com/prod-isp-static/?utm_source=interceptsuite&utm_medium=partner&utm_campaign=interceptsuite_github)** - reliable residential, ISP, datacenter and mobile proxies with coverage in 200+ countries and HTTP(S)/SOCKS5 support, built for web scraping, automation and data collection. Use promo code **SUITE** for 7% off Static ISP proxies.

## Download

<div align="center">
  <a href="https://proxybridge.interceptsuite.com/download/">
    <img src="img/download-button.svg" alt="Download" height="42">
  </a>
  &nbsp;&nbsp;
  <a href="https://proxybridge.interceptsuite.com/docs/">
    <img src="img/documentation-button.svg" alt="Documentation" height="42">
  </a>
</div>

| Platform | Requirements |
| -------- | ------------ |
| Windows | Windows 10 or 11 (x64), or Windows Server 2016 or later (x64) |
| macOS | macOS 15 or later, Intel (x64) and Apple silicon (ARM64) |
| Linux | x64 or ARM64, kernel 5.11 or later with BTF and cgroup v2 (Ubuntu 22.04, Debian 12, RHEL 9 and newer). WSL is not supported |
| Android | Android 10 (API 29) or later |
| iOS | iOS 16 or later |


> [!CAUTION]
> **Beware of fake ProxyBridge downloads.** Some unofficial sites distribute malware under the ProxyBridge name. Download only from this repository or [interceptsuite.com/download/proxybridge](https://proxybridge.interceptsuite.com/download/), or build from source. ProxyBridge contacts no server except its update feed (`download.interceptsuite.com/proxybridge.json`), on launch or when you check for updates.

## Features

- **Per-process routing** - send traffic from chosen applications through SOCKS5 or HTTP proxies, or direct, or block it
- **Works with proxy-unaware apps** - system-level interception, no changes to the application
- **TCP and UDP** - HTTP/HTTPS, HTTP/3, SSH, RDP, databases, games, DTLS, DNS and more
- **Flexible rules** - match processes, IPs, ports, protocols and host names, with wildcards and IPv4/IPv6
- **GUI and CLI** on Windows, macOS and Linux, with profiles and rule import/export
- **iOS and Android apps** - route a phone's traffic through a proxy by destination: domain, IP or CIDR, port and protocol

## Screenshots

- [macOS screenshots](MacOS/README.md#screenshots)
- [Windows screenshots](Windows/README.md#screenshots)
- [Linux screenshots](Linux/README.md#screenshots)
- [iOS screenshots](iOS/README.md#screenshots)
- [Android screenshots](Android/README.md#screenshots)


## Inspect redirected traffic with InterceptSuite

**[InterceptSuite](https://interceptsuite.com/?utm_source=proxybridge)** is a cross-platform MITM proxy for inspecting, intercepting, and modifying network traffic. Use ProxyBridge to redirect application or system traffic to InterceptSuite's SOCKS5 proxy and inspect supported protocols in real time.

With InterceptSuite, you can:

- **Intercept TLS/SSL:** Decrypt and inspect encrypted connections using MITM.
- **Inspect multiple protocols:** Work with TCP, UDP, STARTTLS, DTLS, QUIC, and custom protocols.
- **Modify traffic live:** Edit requests and responses before forwarding them.
- **Analyze and replay:** Inspect traffic and replay captured data during testing.
- **Automate workflows:** Use scripting to customize traffic handling and analysis.

**ProxyBridge gets the traffic to the proxy. InterceptSuite gives you the tools to inspect and work with it.**

[**Start your free trial — no credit card required →**](https://interceptsuite.com/?utm_source=proxybridge)

## License

MIT License - See LICENSE file for details

## Author

Sourav Kalal ([X](https://x.com/Ano_F_), [LinkedIn](https://www.linkedin.com/in/sourav-kalal/)) / InterceptSuite ([X](https://x.com/InterceptSuite), [LinkedIn](https://www.linkedin.com/company/interceptsuite/))

## Credits

**Windows Implementation:**
This project is built on top of [WinDivert](https://reqrypt.org/windivert.html) by basil00. WinDivert is a powerful Windows packet capture and manipulation library that makes kernel-level packet interception possible. Special thanks to the WinDivert project for providing such a robust foundation.

Based on the StreamDump example from WinDivert:
https://reqrypt.org/samples/streamdump.html

The Windows GUI and CLI are written in native C using the Win32 API, keeping the footprint small and startup instant.

**macOS Implementation:**
Built using Apple's Network Extension framework for transparent proxy capabilities on macOS.

**Linux Implementation:**
Built on eBPF with a GTK3 GUI. See [Linux/README.md](Linux/README.md).

**iOS Implementation:**
Built on a Network Extension packet tunnel. The packet stack that turns the device's packets into TCP connections and UDP flows is [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) by heiher (MIT licence), which includes lwIP and other open-source libraries. Special thanks to the hev-socks5-tunnel project. See [iOS/README.md](iOS/README.md).

**Android Implementation:**
Built on the Android `VpnService`. The packet stack that turns the device's packets into TCP connections and UDP flows is [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) by heiher (MIT licence), which includes lwIP and other open-source libraries. Special thanks to the hev-socks5-tunnel project. See [Android/README.md](Android/README.md).
