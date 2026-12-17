# ProxyBridge for Linux

Route any Linux application through SOCKS5 or HTTP proxies, with rules by process, address, port, protocol and domain. Built on eBPF, with a GTK3 window and a command line program.

<div align="center">
  <a href="https://proxybridge.interceptsuite.com/download/">
    <img src="../img/download-button.svg" alt="Download" height="60">
  </a>
  &nbsp;&nbsp;
  <a href="https://proxybridge.interceptsuite.com/docs/installation-linux/">
    <img src="../img/documentation-button.svg" alt="Documentation" height="60">
  </a>
</div>

Installation, rules, proxy servers, the command line, profiles, troubleshooting and how it works are all in the documentation.

## Screenshots

<p align="center">
  <img src="../img/Linux/Connections.png" alt="Main window: connection log" width="800"/>
</p>

<p align="center">
  <img src="../img/Linux/Proxy-Server.png" alt="Proxy settings and the proxy test" width="800"/>
</p>

<p align="center">
  <img src="../img/Linux/Proxy-Rules.png" alt="Proxy rules" width="800"/>
</p>

<p align="center">
  <img src="../img/Linux/Rule-Editor.png" alt="Rule editor" width="500"/>
</p>

<p align="center">
  <img src="../img/Linux/Live-Connection.png" alt="Live connections" width="800"/>
</p>

<p align="center">
  <img src="../img/Linux/Proxy-CLI.png" alt="The command line program running a profile" width="700"/>
</p>

## How a packet travels

ProxyBridge does not capture packets. eBPF programs attached to the root cgroup hook the socket calls (`connect()`, `sendmsg()`, `recvmsg()`), so the kernel decides before any packet exists.

```mermaid
flowchart TD
    A["Application calls connect()<br/>or sendmsg()"] --> B["eBPF hook in the kernel<br/>identifies the executable<br/>and looks up its rules"]
    B -->|"Direct, or no rule matched"| C["Unchanged: the kernel sends the<br/>traffic itself, no extra cost"]
    B -->|"Block"| D["connect() fails with EPERM"]
    B -->|"Proxy"| E["Destination rewritten to the local relay<br/>TCP 127.0.0.1:24010 / UDP 24011<br/>original destination saved in a kernel map"]
    B -->|"Kernel cannot decide"| F["Sent to the relay as 'decide':<br/>the userspace rule engine chooses<br/>and teaches the kernel"]
    C --> N["Network and destination server"]
    E --> R["Relay reads the original destination"]
    F --> R
    R --> P["Relay opens its own connection to the proxy<br/>SOCKS5 or HTTP CONNECT<br/>(UDP: SOCKS5 UDP ASSOCIATE)"]
    P --> S["Proxy forwards to the destination"]
    S -. "reply" .-> R
    R -. "reply to the application;<br/>recvmsg hook restores the real source address" .-> A
```

For TCP the original destination travels in a map keyed by the client's source port, and `getpeername()` on the socket still returns it. For UDP the original destination is encoded in a loopback address (`127.x.y.z`), so one socket can talk to many destinations. The decision is made once per connection or flow, not per packet.

## Build from Source

### Requirements

- x86_64 or arm64 (aarch64) machine; Linux kernel 5.11+ with BTF and cgroup v2 (to run); GCC, Make, **clang** and **bpftool** (to build the eBPF object and skeleton)
- Development libraries:
  - curl and bzip2 (the first build downloads pinned, checksum-verified libbpf, libelf (elfutils) and zlib sources, builds them
    as static libraries into `~/.cache/proxybridge`, and links them in: the library and the command line program need only glibc
    at run time, no libelf, zlib or libbpf package)
  - libgtk-3-dev (optional, for GUI) or gtk3-devel (Fedora/RHEL)
  - pkg-config

Binaries are built against a glibc 2.34 baseline (Ubuntu 22.04, Debian 12, RHEL 9 and newer run them), with LTO, FORTIFY_SOURCE=3,
full RELRO, BIND_NOW, PIE, stack protector and CET (x86_64) or branch-protection (arm64) flags; `Linux/tests/check_binaries.sh` audits this on every build (issue #146).

### Building

1. **Install build dependencies:**

   **Debian/Ubuntu/Mint:**
   ```bash
   sudo apt-get update
   sudo apt-get install build-essential gcc make clang bpftool \
       curl bzip2 libgtk-3-dev pkg-config
   ```

   **Fedora:**
   ```bash
   sudo dnf install gcc make clang bpftool \
       curl bzip2 gtk3-devel pkg-config
   ```

   **Arch/Manjaro:**
   ```bash
   sudo pacman -S base-devel gcc make clang bpf \
       curl bzip2 gtk3 pkg-config
   ```

2. **Clone or download ProxyBridge source code:**
   ```bash
   git clone https://github.com/InterceptSuite/ProxyBridge.git
   cd ProxyBridge/Linux
   ```

3. **Build using the build script:**
   ```bash
   chmod +x build.sh
   ./build.sh
   ```

   This will compile:
   - `libproxybridge.so` - Core library
   - `ProxyBridge` - CLI application
   - `ProxyBridgeGUI` - GUI application (if GTK3 is available)

4. **Install to system paths:**
   ```bash
   sudo ./setup.sh
   ```

   Or manually copy binaries:
   ```bash
   sudo cp output/libproxybridge.so /usr/local/lib/
   sudo cp output/ProxyBridge /usr/local/bin/
   sudo cp output/ProxyBridgeGUI /usr/local/bin/  # If GUI was built
   sudo ldconfig
   ```

### Build Output

After successful build, binaries will be in the `output/` directory:
- `output/libproxybridge.so` - Shared library
- `output/ProxyBridge` - CLI binary
- `output/ProxyBridgeGUI` - GUI binary (if GTK3 available)

### Manual Compilation

**Library:**
```bash
cd src
make            # builds bpf/proxybridge.bpf.o, proxybridge.skel.h and libproxybridge.so
make test-rules # parser/matcher unit tests (ASan + UBSan)
```

**CLI:**
```bash
cd cli
gcc -Wall -Wextra -O3 -I../src \
    -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE \
    -Wformat -Wformat-security -Werror=format-security \
    -fno-strict-overflow -fno-delete-null-pointer-checks -fwrapv \
    -c main.c -o main.o

gcc -o ProxyBridge main.o \
    -L../src -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -s \
    -Wl,-rpath,/usr/local/lib \
    -lproxybridge -lpthread
```

**Full end-to-end suite (`tests/e2e_full.sh`).** Runs the installed or built CLI with real `.pbprofile` files in front of two Nexus instances and compares **engine off with engine on**: the same Python client (TCP, UDP, real DNS packets over UDP and TCP, QUIC Version Negotiation datagrams, load) must get identical results either way, and the proxy logs must show the traffic went through the proxy, or did not for DIRECT and BLOCK rules. Phases: baseline, all proxied, TCP-only, UDP-only, all direct, UDP blocked, DNS via proxy on vs off (host name vs address sent to the proxy), load (500 TCP connections, 1000 UDP sockets, 700 one-shot resolver sockets, datagram rate ramp), **real HTTP/3** with a curl that supports it (QUIC over SOCKS5 UDP ASSOCIATE, skipped when offline), and failure handling (wrong password, dead proxy, restarted proxy). It prints throughput, latency and loss for both modes. `sudo NODE=... NEXUS_JS=... PB_BIN=/usr/local/bin/ProxyBridge tests/e2e_full.sh`; `PHASES="2 8"`, `CLIENT_SCENARIOS`, `KEEP_PROFILES`, `KEEP_LOGS` select and keep things (see the script header). It needs root, node, python3 and the Nexus script; it adds one line to `/etc/hosts` for the DNS-via-proxy phase and removes it on exit.

**Testing against Nexus Proxy.** [Nexus Proxy](https://github.com/InterceptSuite/nexus-proxy) is a Node.js SOCKS5 server that really forwards TCP and UDP. `tests/e2e_nexus.sh` runs ProxyBridge in front of two Nexus instances (one with a username/password) with real origin servers and a real DNS server, and checks rules by IP, port, port range, process, CIDR and domain, TCP and UDP, 200 MB / 100 MB checksummed transfers, 100 parallel and 1,500 sequential connections, 300 concurrent UDP sockets, 59 KB datagrams, a sustained UDP stream, and recovery after the proxy restarts. Nexus Proxy 1.1 and later does UDP ASSOCIATE on Linux; older copies cannot (their IPv6 relay socket binds `0.0.0.0`, IPv4 destinations are not sent as `::ffff:` addresses, and mapped replies are not matched), `tests/nexus-linux-udp.patch` fixes such a copy, and without it the UDP checks are skipped. Nexus limits each client IP to 500 connections by default (`--max-per-ip` raises it), so the 10,000-connection scale test uses a different server.

## Testing


```bash
cd Linux && ./build.sh                            # builds in a temp dir, final files land in Linux/output/
cd src && make test-rules BUILD_DIR=/tmp/pbt      # rule engine + DNS parser tests (no root needed)
profile/tests/run_tests.sh                        # .pbprofile reader/writer incl. fuzzing, under ASan/UBSan (no root needed)
cd tests && ./run_relay_test.sh both              # relay tests, plain and ASan/UBSan (no root needed)
cd ../../tests && sudo ./e2e.sh                   # end-to-end with real kernel hooks (root); uses Linux/output, override with PB_DIR=
sudo ./e2e_domains.sh                             # domain rules with a real resolver client (root, needs dig)
sudo ./e2e_rules.sh                               # every rule form + every proxy type, incl. HTTP auth and UDP rules (root)
sudo ./e2e_profile.sh                             # `ProxyBridge --profile`: Windows-format profiles on the live datapath (root)
sudo ./e2e_faults.sh                              # misbehaving SOCKS5/HTTP proxies: every failure code, stalls, early closes, 255-byte logins, 4 MiB integrity, a dead proxy cannot starve a healthy one (root)
sudo ./e2e_udp.sh                                 # UDP through SOCKS5 UDP ASSOCIATE: normal and malformed proxies, sizes, many sockets, BLOCK/DIRECT/HTTP, IPv6 (root)
sudo ./e2e_rules_diff.sh                          # random rule sets vs an independent reference: kernel fast path and slow path, TCP and UDP (root)
sudo ./e2e_logging.sh                             # connection log: de-duplication, log-every-connection, one line per decision (root)
./e2e_checker.sh                                  # the proxy check against working and broken proxies (no root)
sudo ./gui_ui.sh                                  # drives the real windows and dialogs: proxies, rules, profiles, file choosers, menus, engine - once with its own engine and once through a service (root, needs broadwayd)
sudo ./e2e_btrfs.sh                               # programs that live on Btrfs (Fedora's default): its per-subvolume stat() device must not defeat rules, DIRECT and the UDP sender check (root, needs mkfs.btrfs and a loop device; skips otherwise)
sudo ./e2e_daemon.sh                              # the service: protocol and random garbage, access control by group, profile store, engine control, live connections, batch, Start at Boot (root)
sudo ./e2e_service.sh                             # the service under real systemd with the installer's exact unit: sandbox, eBPF, crash and restart, stop (root, systemd)
sudo ./gui_service.sh                             # the shipped GUI run by an unprivileged user in front of a real service (root, needs broadwayd and setpriv)
sudo ./coverage.sh                                # line coverage of everything above plus the unit tests; `./coverage.sh unit` needs no root
sudo ./e2e_parity.sh                              # per-proxy host-name sending and per-rule localhost, incl. a hostile DNS name (root, needs dig)
sudo ./api_live.sh                                # library API: edit/move/disable/delete rules and proxies on the live datapath (root)
sudo BPFTOOL=$(command -v bpftool) ./e2e_security.sh   # relay hand-off cannot be hijacked from another loopback address (root)
sudo ./churn.sh 3000                              # rule/proxy churn with live traffic: memory, fds and threads must stay flat (root)
sudo ./e2e_openssh.sh                             # interoperability with a real third-party SOCKS5 server (OpenSSH ssh -D), 40 MB each way (root)
sudo NODE=$(command -v node) NEXUS_JS=/path/to/nexus-proxy/script.js ./e2e_nexus.sh   # against Nexus Proxy, a real forwarding SOCKS5 server with UDP (root)
sudo ./scale.sh 10000                             # 10,000 concurrent proxied connections (root)
sudo ./gui_headless.sh <ProxyBridgeGUI> <libdir>  # the real GTK GUI under the Broadway backend (root, needs broadwayd)
gui/tests/run_tests.sh                            # GUI config/profile storage, JSON and event-queue tests (ASan, UBSan, TSan; no root needed)
```

## License

MIT License - See LICENSE file for details
