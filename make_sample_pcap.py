#!/usr/bin/env python3
"""Generate a synthetic sample.pcap so the analyzer can be demoed without root
access or a live network. Includes DNS, HTTP, HTTPS, ICMP, ARP and a port scan."""

import random
from scapy.all import ARP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

random.seed(1)
CLIENT, SERVER, DNS_SRV, SCANNER = "192.168.1.10", "93.184.216.34", "8.8.8.8", "10.0.0.99"
pkts = []

# ARP
pkts.append(Ether() / ARP(op=1, psrc=CLIENT, pdst="192.168.1.1"))
pkts.append(Ether() / ARP(op=2, psrc="192.168.1.1", hwsrc="aa:bb:cc:dd:ee:ff", pdst=CLIENT))

# DNS queries + responses
for name in ["example.com", "example.com", "github.com", "wikipedia.org"]:
    sport = random.randint(40000, 60000)
    pkts.append(Ether() / IP(src=CLIENT, dst=DNS_SRV) / UDP(sport=sport, dport=53)
                / DNS(rd=1, qd=DNSQR(qname=name)))
    pkts.append(Ether() / IP(src=DNS_SRV, dst=CLIENT) / UDP(sport=53, dport=sport)
                / DNS(qr=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=SERVER)))

# HTTP request/response with TCP handshake
sp = 51000
pkts.append(Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=sp, dport=80, flags="S"))
pkts.append(Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=80, dport=sp, flags="SA"))
pkts.append(Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=sp, dport=80, flags="A"))
pkts.append(Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=sp, dport=80, flags="PA")
            / Raw(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"))
pkts.append(Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=80, dport=sp, flags="PA")
            / Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 1256\r\n\r\n" + b"x" * 1256))

# HTTPS-like traffic
for _ in range(10):
    pkts.append(Ether() / IP(src=CLIENT, dst="142.250.4.100") / TCP(sport=52000, dport=443, flags="PA")
                / Raw(b"\x17\x03\x03" + bytes(random.randint(0, 255) for _ in range(200))))

# ICMP ping
for i in range(3):
    pkts.append(Ether() / IP(src=CLIENT, dst=DNS_SRV) / ICMP(type=8, id=1, seq=i))
    pkts.append(Ether() / IP(src=DNS_SRV, dst=CLIENT) / ICMP(type=0, id=1, seq=i))

# Port scan: SYNs to 25 different ports
for port in range(20, 45):
    pkts.append(Ether() / IP(src=SCANNER, dst=CLIENT) / TCP(sport=44444, dport=port, flags="S"))

for i, p in enumerate(pkts):
    p.time = 1_700_000_000 + i * 0.05

wrpcap("sample.pcap", pkts)
print(f"Wrote sample.pcap with {len(pkts)} packets")
