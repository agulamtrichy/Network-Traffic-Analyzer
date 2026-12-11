import argparse
from collections import Counter
from datetime import datetime
from scapy.all import sniff, wrpcap, IP, TCP, UDP, ICMP, DNS, DNSQR

# Global counters for summary statistics
protocol_counts = Counter()
ip_talkers = Counter()
captured_packets = []


def analyze_packet(packet):
    """Callback function executed for every captured packet."""
    captured_packets.append(packet)
    timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]

    # Only process packets with an IP layer
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        ip_talkers[src_ip] += 1
        pkt_len = len(packet)

        # TCP Traffic
        if TCP in packet:
            protocol_counts["TCP"] += 1
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            flags = packet[TCP].flags
            print(f"[{timestamp}] TCP  | {src_ip}:{sport} -> {dst_ip}:{dport} | Flags: {flags} | Size: {pkt_len}B")

        # UDP Traffic (including DNS inspection)
        elif UDP in packet:
            protocol_counts["UDP"] += 1
            sport = packet[UDP].sport
            dport = packet[UDP].dport

            # Check for DNS Query
            if packet.haslayer(DNS) and packet.getlayer(DNS).qr == 0 and packet.haslayer(DNSQR):
                protocol_counts["DNS"] += 1
                domain = packet[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                print(f"[{timestamp}] DNS  | {src_ip} queried -> {domain}")
            else:
                print(f"[{timestamp}] UDP  | {src_ip}:{sport} -> {dst_ip}:{dport} | Size: {pkt_len}B")

        # ICMP Traffic (Ping, etc.)
        elif ICMP in packet:
            protocol_counts["ICMP"] += 1
            icmp_type = packet[ICMP].type
            print(f"[{timestamp}] ICMP | {src_ip} -> {dst_ip} | Type: {icmp_type} | Size: {pkt_len}B")

        # Other IP Protocols
        else:
            protocol_counts["OTHER_IP"] += 1
            print(f"[{timestamp}] IP   | {src_ip} -> {dst_ip} | Proto: {packet[IP].proto} | Size: {pkt_len}B")


def print_summary():
    """Displays traffic statistics once sniffing stops."""
    print("\n" + "=" * 55)
    print("NETWORK TRAFFIC SUMMARY")
    print("=" * 55)
    print(f"Total Packets Captured: {len(captured_packets)}\n")

    print("Protocol Breakdown:")
    for proto, count in protocol_counts.most_common():
        print(f"  - {proto:<10}: {count}")

    print("\nTop 5 Source IP Addresses:")
    for ip, count in ip_talkers.most_common(5):
        print(f"  - {ip:<16}: {count} packets")
    print("=" * 55)


def main():
    parser = argparse.ArgumentParser(description="Live Python Network Traffic Analyzer")
    parser.add_argument("-i", "--interface", help="Network interface (e.g., eth0, wlan0, Wi-Fi)", default=None)
    parser.add_argument("-c", "--count", type=int, help="Number of packets to capture (0 = unlimited)", default=0)
    parser.add_argument("-f", "--filter", help="BPF filter (e.g., 'tcp port 80', 'udp', 'icmp')", default="")
    parser.add_argument("-o", "--output", help="Save capture to a .pcap file", default=None)
    args = parser.parse_args()

    print(f"Starting capture on interface: {args.interface or 'Default'}...")
    if args.filter:
        print(f"Applied BPF Filter: '{args.filter}'")
    print("Press Ctrl+C to stop and view summary.\n")

    try:
        sniff(
            iface=args.interface,
            prn=analyze_packet,
            count=args.count,
            filter=args.filter,
            store=False  # We store manually in captured_packets
        )
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("\n[Error] Permission denied. Run with sudo (Linux/Mac) or as Administrator (Windows).")
        return
    finally:
        print_summary()
        if args.output and captured_packets:
            wrpcap(args.output, captured_packets)
            print(f"Saved {len(captured_packets)} packets to {args.output}")


if __name__ == "__main__":
    main()