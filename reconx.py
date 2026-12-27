import socket
import nmap
from datetime import datetime


def port_scan(target, start_port, end_port):
    open_ports = []

    print(f"\nScanning {target} ({start_port}-{end_port})...")

    for port in range(start_port, end_port + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)

            if sock.connect_ex((target, port)) == 0:
                print(f"[+] Open port: {port}")
                open_ports.append(port)

    return open_ports


def banner_grab(target, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            sock.connect((target, port))
            return sock.recv(1024).decode("utf-8", errors="ignore").strip()
    except socket.error:
        return None


def service_scan(target, start_port, end_port):
    try:
        scanner = nmap.PortScanner()
        scanner.scan(hosts=target, ports=f"{start_port}-{end_port}", arguments="-sV")
        return scanner[target]
    except Exception as error:
        print(f"[!] Nmap error: {error}")
        return None


def net_scan(target, start_port, end_port):
    start_time = datetime.now()

    open_ports = port_scan(target, start_port, end_port)

    for port in open_ports:
        banner = banner_grab(target, port)
        if banner:
            print(f"[+] Banner on {port}: {banner}")

    print("\n[*] Detecting services with Nmap...")
    result = service_scan(target, start_port, end_port)

    if result and "tcp" in result:
        for port, details in result["tcp"].items():
            if details["state"] == "open":
                service = details.get("name", "unknown")
                product = details.get("product", "")
                version = details.get("version", "")
                print(f"[+] {port}: {service} {product} {version}".strip())
    elif result is not None:
        print("No open TCP ports found in this range.")

    print(f"\nScan completed in {datetime.now() - start_time}")


if __name__ == "__main__":
    target = input("Target IP or hostname: ").strip()

    try:
        target = socket.gethostbyname(target)
        start_port = int(input("Starting port: "))
        end_port = int(input("Ending port: "))

        if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
            raise ValueError("Ports must be between 1 and 65535.")
        if start_port > end_port:
            raise ValueError("Starting port cannot be greater than ending port.")

        net_scan(target, start_port, end_port)

    except (ValueError, socket.gaierror) as error:
        print(f"[!] Invalid input: {error}")
