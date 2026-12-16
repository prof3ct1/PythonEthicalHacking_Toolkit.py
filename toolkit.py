#import from python databases
from datetime import datetime
import ipaddress
from pathlib import Path
import socket

#import from my scripts
from dns_monitor import capture_dns_queries
from file_encrypt_decrypt import decrypt_file_path, encrypt_file_path
from nmap_port_scanner import run_nmap_scan

BASE = Path(__file__).resolve().parent
OUT = BASE / "output"
OUT.mkdir(exist_ok=True)

#function for path fetching
def fix_path(raw: str) -> Path:
    p = Path(raw.strip().strip('"').strip("'"))
    return p if p.is_absolute() else (BASE / p).resolve()

#function for if you want to encrypt saved results
def save_result(name: str, text: str) -> None:
    enc = input("Encrypt saved output? [y/N]: ").strip().lower() in {"y", "yes"}
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    txt_file = OUT / f"{name}_{stamp}.txt"
    txt_file.write_text(text, encoding="utf-8")

    if enc:
        key_file = OUT / f"{name}_{stamp}.key"
        enc_file, key_file = encrypt_file_path(txt_file, key_file)
        txt_file.unlink(missing_ok=True)
        print(f"Saved encrypted: {enc_file}\nKey file: {key_file}")
    else:
        print(f"Save: {txt_file}")

#function to fetch nmap scan
def nmap_scan() -> None:
    target = str(ipaddress.ip_address(input("Target IP: ").strip()))
    report = run_nmap_scan(target)
    print("\n" + report)
    save_result("nmap", report)

#function to perform dns/hostname lookup
def dns_lookup() -> None:
    lookup = input("Hostname or IP: ").strip()
    if not lookup:
        print("Error: Enter a hostname or IP address")
        return
    try:
        ipaddress.ip_address(lookup)
        try:
            host, aliases, addrs = socket.gethostbyaddr(lookup)
            report = (
                f"Query: {lookup}\n"
                f"PTR: {host}\n"
                f"Aliases: {','.join(aliases) or 'None'}\n"
                f"IPs: {','.join(addrs) or lookup}\n"
            )
        except socket.herror as e:
            print(f"Error: DNS lookup failed for '{lookup}' ({e}).")
            return
    except ValueError:
        try:
                ips = sorted({info[4][0] for info in socket.getaddrinfo(lookup, None)})
                report = f"Query: {lookup}\nResolved IPs: {','.join(ips) or 'None'}\n"
        except socket.gaierror as e:
                print(f"Error: Could not resolve hostname '{lookup}' ({e}).")
                return
    print("\n" + report)
    save_result("dns_lookup", report)

def dns_sniff() -> None:
    sniffa = input("How many queries to capture?").strip()
    try:
        count = int(sniffa) if sniffa else 15
    except ValueError:
        print("Error: Enter a valid, whole number")
        return
    if count < 1:
        print("Error: Must query at least 1 DNS")
        return
    lines = capture_dns_queries(max_queries=count, print_live=True)
    report = "\n".join(lines) + ("\n" if lines else "No DNS queries captured.\n")
    save_result("dns_capture", report)

#function to fetch file encryption
def enc_file() -> None:
    f2enc = input("File to encrypt: ").strip()
    if not f2enc:
        print("Error: No file path entered")
        return
    secret = fix_path(f2enc)
    if not secret.is_file():
        print("Error: File not found: {secret}")
        return
    key = fix_path(input("Key path [output/<file>.key]: ") or str(OUT / f"{secret.name}.key"))
    enc_path, key_path = encrypt_file_path(secret, key)
    print(f"Encrypted: {enc_path}\nKey: {key_path}")

#function to fetch file decryption
def dec_file() -> None:
    f2dec = input("File to decrypt: ").strip()
    dec_key = input("Key file path:").strip()
    if not f2dec or not dec_key:
        print("Error: Both encrypted file path and key path are required")
        return
    crack = fix_path(f2dec)
    key = fix_path(dec_key)
    if not crack.is_file():
        print(f"Error: No encrypted file found: {f2dec}")
        return
    if not key.is_file():
        print(f"Error: Key file not found: {key}")
        return
    default_out = OUT / (crack.name[:-10] if crack.name.endswith(".encrypted") else f"restored_{crack.name}")
    out = fix_path(input(f"Output path [{default_out}]: ") or str(default_out))
    print(f"Decrypted: {decrypt_file_path(crack, key, out)}")

#main menu function
def main() -> None:
    menu = {
        "1": ("Nmap Scan", nmap_scan),
        "2": ("DNS / Hostname Lookup", dns_lookup),
        "3": ("Live DNS Capture", dns_sniff),
        "4": ("Encrypt a File", enc_file),
        "5": ("Decrypt a File", dec_file),
    }
    while True:
        print("\n=== Toolkit ===")
        for k, (label, _) in menu.items():
            print(f"{k}. {label}")
        print("6: Quit")

        choice = input("Choose: ").strip().lower()
        if choice in {"6", "q", "quit"}:
            break
        if choice in menu:
            try:
                menu[choice][1]()
            except Exception as wrong:
                print(f"Error: {wrong}")
        else:
            print("Invalid choice")

if __name__ == "__main__":
    main()