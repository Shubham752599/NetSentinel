
import subprocess
import re
import ipaddress
import platform
import socket
import json
import os
import urllib.request
import urllib.error
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor


API_URL = "https://netsentinel-backend-uskp.onrender.com/api/network/sync"


def get_local_network():
    local_ip = socket.gethostbyname(socket.gethostname())

    if local_ip.startswith("127."):
        raise RuntimeError("Wi-Fi IPv4 address not detected.")

    network = ipaddress.ip_network(f"{local_ip}/24", strict=False)
    return local_ip, network


def ping_device(ip):
    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", "500", str(ip)],
            capture_output=True,
            text=True,
            timeout=3
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def scan_network(local_ip, network):
    print("Scanning local network... Please wait.")

    hosts = [
        str(ip) for ip in network.hosts()
        if str(ip) != local_ip
    ]

    with ThreadPoolExecutor(max_workers=64) as executor:
        list(executor.map(ping_device, hosts))

    result = subprocess.run(
        ["arp", "-a"],
        capture_output=True,
        text=True,
        timeout=15
    )

    devices = []

    pattern = (
        r"(\d{1,3}(?:\.\d{1,3}){3})\s+"
        r"([0-9a-fA-F-]{17})\s+"
        r"(dynamic|static)"
    )

    for line in result.stdout.splitlines():
        match = re.search(pattern, line, re.IGNORECASE)

        if not match:
            continue

        ip = match.group(1)
        mac = match.group(2).replace("-", ":").upper()

        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue

        if (
            ip == local_ip
            or address not in network
            or address.is_multicast
            or address.is_unspecified
            or address == network.broadcast_address
            or mac == "FF:FF:FF:FF:FF:FF"
        ):
            continue

        devices.append({
            "ip_address": ip,
            "mac_address": mac,
            "entry_type": match.group(3).lower()
        })

    return devices


def sync_to_cloud(data):
    token = os.getenv("LOCAL_SCANNER_TOKEN")

    if not token:
        raise RuntimeError("LOCAL_SCANNER_TOKEN is not set.")

    payload = json.dumps(data).encode("utf-8")

    request = urllib.request.Request(
        API_URL,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "X-Scanner-Token": token
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            result = json.loads(response.read().decode("utf-8"))
            print("\nCloud Sync Response:")
            print(json.dumps(result, indent=4))

    except urllib.error.HTTPError as error:
            print("\nCloud Sync Error Details")
            print("HTTP Status:", error.code)
            print("Reason:", error.reason)
            print("Headers:", error.headers)

            body = error.read()
            print("Error URL:", error.url)
            print("Content Type:", error.headers.get("Content-Type"))
            print("Response Body:", repr(body.decode("utf-8", errors="replace")))
    except urllib.error.URLError as error:
        print("Could not connect to cloud backend:", error.reason)


def main():
    if platform.system() != "Windows":
        raise RuntimeError("Windows only.")

    local_ip, network = get_local_network()
    devices = scan_network(local_ip, network)

    output = {
        "scan_time": datetime.now().isoformat(),
        "local_ip": local_ip,
        "network": str(network),
        "discovery_method": "Active ping + ARP",
        "total_devices": len(devices),
        "devices": devices
    }

    print("\nLocal Scan Result:")
    print(json.dumps(output, indent=4))

    sync_to_cloud(output)


if __name__ == "__main__":
    main()
