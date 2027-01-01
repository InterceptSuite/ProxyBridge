#!/usr/bin/env python3
"""Regression test for issue #341: a UDP datagram sent right before close() must still arrive.

Run it with ProxyBridge stopped (baseline) and started (any profile). Every line must read 5/5 in both runs,
except "loopback" while Proxy > Capture Localhost UDP is on (it is off by default): that case can lose datagrams.
Sends 5 datagrams that close immediately and 5 that close after 250 ms, and counts what a local listener receives.
"""
import collections, socket, subprocess, sys, threading, time

def default_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("192.0.2.1", 9)); ip = s.getsockname()[0]; s.close(); return ip

def broadcast_of(ip):
    out = subprocess.run(["ifconfig"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if f"inet {ip} " in line and "broadcast" in line:
            return line.split("broadcast")[1].split()[0]
    sys.exit("no broadcast address found for " + ip)

def run_case(name, dst, port, bcast=False, group=None, ip=None):
    counts, stop = collections.Counter(), threading.Event()
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    rx.bind(("", port)); rx.settimeout(0.2)
    if group: rx.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(ip))
    def listen():
        while not stop.is_set():
            try: counts[rx.recv(64).decode()] += 1
            except OSError: pass
    t = threading.Thread(target=listen); t.start(); time.sleep(0.3)
    for kind, delay in (("imm", 0), ("dly", 0.25)):
        for i in range(5):
            tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            if bcast: tx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if group: tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
            tx.sendto(f"{kind}{i}".encode(), (dst, port))
            if delay: time.sleep(delay)
            tx.close(); time.sleep(0.4)
    time.sleep(0.5); stop.set(); t.join(); rx.close()
    imm = sum(v for k, v in counts.items() if k.startswith("imm")); dly = sum(v for k, v in counts.items() if k.startswith("dly"))
    print(f"{name:34s} immediate close {imm}/5   delayed close {dly}/5")
    return imm == 5 and dly == 5

ip = default_ip(); bc = broadcast_of(ip)
ok = all([
    run_case("subnet broadcast " + bc, bc, 59870, bcast=True),
    run_case("limited broadcast", "255.255.255.255", 59871, bcast=True),
    run_case("multicast 224.0.0.251", "224.0.0.251", 59872, group="224.0.0.251", ip=ip),
    run_case("loopback", "127.0.0.1", 59873),
])
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
