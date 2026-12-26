"""Simple Network Packet Analyzer
Demo (bina admin):  python analyzer.py -r sample.pcap
Live (admin/sudo):  python analyzer.py -c 50
"""
import argparse
from collections import Counter, defaultdict

from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, Raw, rdpcap, sniff

protocols = Counter()           # kis protocol ke kitne packet
senders = Counter()             # kis IP ne kitne packet bheje
websites = Counter()            # kaunse domain DNS me puche gaye
syn_ports = defaultdict(set)    # port scan pakadne ke liye
total = 0


def identify(pkt):
    """Ek packet dekh kar (protocol, source, destination, detail) batata hai."""
    if pkt.haslayer(ARP):
        return "ARP", pkt[ARP].psrc, pkt[ARP].pdst, "MAC address ki puchtaach"
    if not pkt.haslayer(IP):          # simple rakhne ke liye sirf IPv4
        return "Other", "-", "-", ""

    src, dst = pkt[IP].src, pkt[IP].dst

    if pkt.haslayer(DNS) and pkt[DNS].qd is not None:
        name = pkt[DNS].qd.qname.decode(errors="replace").rstrip(".")
        if pkt[DNS].qr == 0:          # 0 = sawaal, 1 = jawab
            websites[name] += 1
            return "DNS", src, dst, "Query: " + name
        return "DNS", src, dst, "Reply: " + name

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        if tcp.flags == "S":          # sirf SYN = naya connection try
            syn_ports[src].add(tcp.dport)
        detail = f"port {tcp.sport} -> {tcp.dport} [{tcp.flags}]"
        data = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
        if data.startswith((b"GET ", b"POST ", b"HTTP/")):
            first_line = data.split(b"\r\n")[0].decode(errors="replace")
            return "HTTP", src, dst, first_line
        if 443 in (tcp.sport, tcp.dport):
            return "HTTPS", src, dst, detail + " (encrypted)"
        return "TCP", src, dst, detail

    if pkt.haslayer(UDP):
        return "UDP", src, dst, f"port {pkt[UDP].sport} -> {pkt[UDP].dport}"
    if pkt.haslayer(ICMP):
        return "ICMP", src, dst, "ping"
    return "IP", src, dst, ""


def handle(pkt):
    """Har packet par ye function chalta hai."""
    global total
    total += 1
    proto, src, dst, detail = identify(pkt)
    protocols[proto] += 1
    if src != "-":
        senders[src] += 1
    print(f"{total:>4}  {proto:<6} {src:<16} -> {dst:<16} {detail}")


def report():
    print("\n========== REPORT ==========")
    print("Total packets:", total)
    for title, data in (("Protocols", protocols), ("Top senders", senders),
                        ("DNS websites", websites)):
        print(f"\n{title}:")
        for name, count in data.most_common(5 if title != "Protocols" else None):
            print(f"  {name:<20} {count}")
    print("\nAlerts:")
    found = False
    for ip, ports in syn_ports.items():
        if len(ports) >= 15:
            print(f"  [!] Port scan ho sakta hai: {ip} ne {len(ports)} ports try kiye")
            found = True
    if not found:
        print("  koi nahi")


def main():
    ap = argparse.ArgumentParser(description="Simple packet analyzer")
    ap.add_argument("-r", "--read", help=".pcap file padho")
    ap.add_argument("-c", "--count", type=int, default=50, help="live me kitne packet")
    args = ap.parse_args()
    try:
        if args.read:
            for pkt in rdpcap(args.read):
                handle(pkt)
        else:
            print("Live capture shuru... (rokne ke liye Ctrl+C)")
            sniff(prn=handle, count=args.count, store=False)
    except KeyboardInterrupt:
        pass
    except FileNotFoundError:
        raise SystemExit("File nahi mili. Folder check karo.")
    except (PermissionError, OSError, RuntimeError) as e:
        raise SystemExit(f"Capture nahi hua: {e}\nAdmin/sudo se chalao (Windows: Npcap install karo).")
    report()


if __name__ == "__main__":
    main()
