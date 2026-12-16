import sys
import ipaddress
import subprocess
import platform
import nmap
from pathlib import Path

#Script still scans both top 1000 TCP and UDP ports
def run_nmap_scan(target_ip: str) -> str:
    ip_str = str(ipaddress.ip_address(target_ip.strip()))
    ping_flag = "-n" if platform.system().lower() == "windows" else "-c"
    try:
        up = subprocess.run(["ping", ping_flag, "1", ip_str], stdout=subprocess.DEVNULL, check=False).returncode == 0
        host_status = "ONLINE" if up else "OFFLINE"
    except Exception as e:
        host_status = f"UNKNOWN ({e})"
    n_port = nmap.PortScanner()
    open_tcp_ports = []
    try:
        n_port.scan(ip_str, arguments="-sT --top-ports 1000")
        if ip_str in n_port.all_hosts() and "tcp" in n_port[ip_str]:
            for port, data in sorted(n_port[ip_str]["tcp"].items()):
                if data.get("state") == "open":
                    open_tcp_ports.append((port, data.get("name", "unknown")))
    except Exception as e:
        open_tcp_ports.append(("ERR", str(e)))
    open_udp_ports = []
    try:
        n_port.scan(ip_str, arguments="-sU --top-ports 1000")
        if ip_str in n_port.all_hosts() and "udp" in n_port[ip_str]:
            for port, data in sorted(n_port[ip_str]["udp"].items()):
                state = data.get("state", "")
                if "open" in state:
                    open_udp_ports.append((port, data.get("name", "unknown"), state))
    except Exception as e:
        open_udp_ports.append(("ERR", str(e), "error"))
    lines = [
        "==========================================",
        "           Host Scan Report               ",
        "==========================================",
        f"Target IP: {ip_str}",
        f"Host Status: {host_status}",
        "------------------------------------------",
        f"\nTCP Open Ports found: {len(open_tcp_ports)}",
    ]
    if open_tcp_ports:
        lines.append("Port\tService")
        lines.extend(f"{p}\t{svc}" for p, svc in open_tcp_ports)
    else:
        lines.append("No open TCP ports found.")
    lines.append(f"\nUDP Open/Filtered Ports found: {len(open_udp_ports)}")
    if open_udp_ports:
        lines.append("Port\tState\tService")
        lines.extend(f"{p}\t{st}\t{svc}" for p, svc, st in open_udp_ports)
    else:
        lines.append("No open UDP ports found.")
    lines.append("=========================================")
    return "\n".join(lines) + "\n"

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Error: Please provide an IP address.")
        sys.exit(1)
    try:
        report = run_nmap_scan(sys.argv[1])
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)
    print("\n" + report)
    Path("host_scan_report.txt").write_text(report, encoding="utf-8")
