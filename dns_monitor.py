# DNS Query Capture Script
# This script captures DNS queries and prints/logs the IP and domain name.

from scapy.all import sniff, IP, DNS, DNSQR
from datetime import datetime
from pathlib import Path

#Main script capturing queries logging date and time
def capture_dns_queries(max_queries: int = 15, print_live: bool = True) -> list[str]:
    if max_queries < 1:
        raise ValueError("max_queries must be at least 1")
    captured = []
    def process_dns_packet(packet):
        if len(captured) >=max_queries:
            return
        if packet.haslayer(IP) and packet.haslayer(DNS) and packet[DNS].qr == 0 and packet.haslayer(DNSQR):
            current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            source_ip = packet[IP].src
            domain = packet[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
            log_line = f"[{current_time}] Source IP: {source_ip} ---> Query: {domain}"
            captured.append(log_line)
            if print_live:
                print(log_line)

    sniff(
        filter="udp port 53",
        prn=process_dns_packet,
        stop_filter=lambda _: len(captured) >= max_queries,
        store=False,
    )
    return captured

#Results printing
if __name__ == "__main__":
    default_max = 15
    log_filename = "dns_log.txt"

    print("Starting DNS capture")
    print("Looking for DNS queries port 53 only")
    print(f"Will end after {default_max} queries.\n")
    results = capture_dns_queries(max_queries=default_max, print_live=True)
    log_path = Path(log_filename)
    log_path.write_text("\n".join(results) + ("\n" if results else ""), encoding="utf-8")
    print(f"\nFinished capturing. Total queries saved: {len(results)}")
    print(f"Results are saved in {log_path}")