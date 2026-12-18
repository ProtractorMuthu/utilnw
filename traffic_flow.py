import curses
from datetime import datetime
import ipaddress
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import ipinfo
import requests

IPINFO_TOKEN = os.environ.get("IPINFO_TOKEN", "YOUR_IPINFO_TOKEN_HERE")

PORT_SERVICES = {
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    123: "NTP",
    443: "HTTPS / TLS",
    1194: "OpenVPN Tunnel",
    4500: "IPsec VPN (NAT-T)",
    7844: "Cloudflare Tunnel",
    41641: "Tailscale / WireGuard",
    51820: "WireGuard VPN",
}


def ensure_tools():
    """Installs tcpdump and iproute2 (for 'ss') if missing on Ubuntu."""
    missing = [
        pkg
        for cmd, pkg in [("tcpdump", "tcpdump"), ("ss", "iproute2")]
        if shutil.which(cmd) is None
    ]
    if missing:
        print(f"[*] Installing missing tools: {', '.join(missing)}...")
        subprocess.run(["apt-get", "update", "-qq"], check=True)
        subprocess.run(["apt-get", "install", "-y", "-qq", *missing], check=True)


def is_public_ip(ip_str):
    try:
        return ipaddress.ip_address(ip_str).is_global
    except ValueError:
        return False


def identify_service(dst_ip, dst_port, src_port):
    """Identifies tunnels, well-known services, and local processes."""
    ip_obj = ipaddress.ip_address(dst_ip)
    if (
        ip_obj in ipaddress.ip_network("198.41.200.0/24")
        or ip_obj in ipaddress.ip_network("198.41.192.0/24")
    ) and dst_port == 7844:
        service = "Cloudflare Tunnel"
    else:
        service = PORT_SERVICES.get(dst_port, f"Port {dst_port}")

    try:
        ss_out = subprocess.check_output(
            ["ss", "-tunp", f"sport = :{src_port}"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        proc_match = re.search(r'users:\(\("([^"]+)"', ss_out)
        if proc_match:
            return f"{service} [{proc_match.group(1)}]"
    except Exception:
        pass

    return service


def fetch_geolocation(ip_str, handler=None):
    """Fetches geolocation with zero API keys (IPinfo public endpoint + ip-api.com fallback)."""
    # 1. Try IPinfo's public unauthenticated JSON endpoint (returns City, Country, Org/ASN)
    try:
        headers = {"Accept": "application/json", "User-Agent": "curl/8.0"}
        resp = requests.get(
            f"https://ipinfo.io{ip_str}/json", headers=headers, timeout=4
        )
        if resp.status_code == 200:
            data = resp.json()
            city = data.get("city", "")
            country = data.get("country", "")
            org = data.get("org", "Unknown Org")
            loc = f"{city}, {country}".strip(", ")
            return f"{loc} | {org}" if loc else org
    except Exception:
        pass

    # 2. Automatic fallback to ip-api.com (completely free, no token, 45 req/min)
    try:
        resp = requests.get(f"http://ip-api.com{ip_str}", timeout=4)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                city = data.get("city", "")
                country = data.get("countryCode", "")
                org = data.get("as") or data.get("isp", "Unknown Org")
                loc = f"{city}, {country}".strip(", ")
                return f"{loc} | {org}" if loc else org
    except Exception as e:
        return f"Lookup error: {e}"

    return "Rate limited / Unavailable"



def background_enrichment(lookup_queue, flows, geo_cache, handler, lock):
    """Resolves IPinfo geolocation & local process names asynchronously so the UI never freezes."""
    while True:
        flow_key, src_port = lookup_queue.get()
        if flow_key is None:
            break

        _, dst_ip, dst_port = flow_key

        # Resolve geolocation (cached by IP)
        if dst_ip not in geo_cache:
            geo_cache[dst_ip] = fetch_geolocation(dst_ip, handler)

        # Resolve service/tunnel & local process
        service = identify_service(dst_ip, dst_port, src_port)

        with lock:
            if flow_key in flows:
                flows[flow_key]["geo"] = geo_cache[dst_ip]
                flows[flow_key]["service"] = service

        lookup_queue.task_done()


def packet_sniffer(flows, lookup_queue, lock, stop_event):
    """Runs tcpdump in a background thread and updates deduplicated (proto, ip, port) flows."""
    cmd = ["tcpdump", "-i", "any", "-n", "-l", "-q", "tcp or udp"]
    pattern = re.compile(
        r"IP\s+(\d+\.\d+\.\d+\.\d+)\.(\d+)\s+>\s+(\d+\.\d+\.\d+\.\d+)\.(\d+):\s+(\w+)"
    )

    process = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )

    try:
        for line in process.stdout:
            if stop_event.is_set():
                break

            match = pattern.search(line)
            if not match:
                continue

            _, src_port, dst_ip, dst_port_str, raw_proto = match.groups()
            if not is_public_ip(dst_ip):
                continue

            dst_port = int(dst_port_str)
            proto = "TCP" if "TCP" in raw_proto.upper() else "UDP"
            flow_key = (proto, dst_ip, dst_port)
            now_str = datetime.now().strftime("%H:%M:%S")

            with lock:
                if flow_key in flows:
                    # Deduplicated: update existing row's packet counter and timestamp
                    flows[flow_key]["packets"] += 1
                    flows[flow_key]["last_seen"] = now_str
                else:
                    # New unique (proto, ip, port) tuple
                    flows[flow_key] = {
                        "proto": proto,
                        "ip": dst_ip,
                        "port": dst_port,
                        "packets": 1,
                        "last_seen": now_str,
                        "service": PORT_SERVICES.get(
                            dst_port, f"Port {dst_port}"
                        ),
                        "geo": "Resolving...",
                    }
                    lookup_queue.put((flow_key, src_port))
    finally:
        process.terminate()


def render_dashboard(stdscr):
    """Main curses UI loop."""
    curses.curs_set(0)
    stdscr.nodelay(True)
    curses.start_color()
    curses.use_default_colors()

    curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_CYAN)  # Header bar
    curses.init_pair(2, curses.COLOR_GREEN, -1)  # Tunnels
    curses.init_pair(3, curses.COLOR_YELLOW, -1)  # UDP
    curses.init_pair(4, curses.COLOR_CYAN, -1)  # TCP

    handler = ipinfo.getHandler(IPINFO_TOKEN)
    flows = {}
    geo_cache = {}
    lock = threading.Lock()
    lookup_queue = queue.Queue()
    stop_event = threading.Event()

    # Start worker threads
    sniffer_thread = threading.Thread(
        target=packet_sniffer,
        args=(flows, lookup_queue, lock, stop_event),
        daemon=True,
    )
    enrich_thread = threading.Thread(
        target=background_enrichment,
        args=(lookup_queue, flows, geo_cache, handler, lock),
        daemon=True,
    )
    sniffer_thread.start()
    enrich_thread.start()

    scroll_offset = 0

    try:
        while True:
            key = stdscr.getch()
            if key in (ord("q"), ord("Q")):
                break
            elif key == curses.KEY_DOWN:
                scroll_offset += 1
            elif key == curses.KEY_UP:
                scroll_offset = max(0, scroll_offset - 1)
            elif key in (ord("c"), ord("C")):
                with lock:
                    flows.clear()
                    scroll_offset = 0

            stdscr.erase()
            height, width = stdscr.getmaxyx()

            with lock:
                # Sort by most recently active flow first
                sorted_flows = sorted(
                    flows.values(), key=lambda x: x["last_seen"], reverse=True
                )
                total_packets = sum(f["packets"] for f in sorted_flows)
                unique_ips = len({f["ip"] for f in sorted_flows})

            # Top Status Banner
            title = (
                f" LIVE TRAFFIC & TUNNEL DASHBOARD | Unique Endpoints (IP:Port): {len(sorted_flows)} "
                f"| Unique IPs: {unique_ips} | Total Packets: {total_packets} "
            )
            stdscr.addstr(
                0,
                0,
                title.ljust(width - 1)[: width - 1],
                curses.color_pair(1) | curses.A_BOLD,
            )

            controls = " Controls: [Up/Down] Scroll  |  [C] Clear Table  |  [Q] Quit"
            if height > 1:
                stdscr.addstr(1, 0, controls[: width - 1], curses.A_DIM)

            # Column Headers
            if height > 3:
                header = (
                    f"{'PROTO':<5} | {'DESTINATION (IP:PORT)':<22} | {'PKTS':>6} | "
                    f"{'LAST SEEN':<8} | {'SERVICE / TUNNEL':<28} | {'GEOLOCATION & ASN'}"
                )
                stdscr.addstr(3, 0, header[: width - 1], curses.A_BOLD)
                stdscr.addstr(4, 0, ("-" * (width - 1))[: width - 1])

            # Clamp scroll offset
            max_rows = max(0, height - 6)
            if scroll_offset > max(0, len(sorted_flows) - max_rows):
                scroll_offset = max(0, len(sorted_flows) - max_rows)

            # Render Table Rows
            visible_flows = sorted_flows[
                scroll_offset : scroll_offset + max_rows
            ]
            for idx, item in enumerate(visible_flows):
                row_y = 5 + idx
                if row_y >= height - 1:
                    break

                dest = f"{item['ip']}:{item['port']}"
                svc = item["service"]
                line = (
                    f"{item['proto']:<5} | {dest:<22} | {item['packets']:>6} | "
                    f"{item['last_seen']:<8} | {svc:<28} | {item['geo']}"
                )

                # Highlight tunnels in green, TCP in cyan, UDP in yellow
                if "Tunnel" in svc or "VPN" in svc or "Tailscale" in svc:
                    color = curses.color_pair(2) | curses.A_BOLD
                elif item["proto"] == "TCP":
                    color = curses.color_pair(4)
                else:
                    color = curses.color_pair(3)

                stdscr.addstr(row_y, 0, line[: width - 1], color)

            stdscr.refresh()
            time.sleep(0.25)

    finally:
        stop_event.set()
        lookup_queue.put((None, None))


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("[-] Run with root privileges: sudo -E ./run.sh")
        sys.exit(1)

    ensure_tools()
    curses.wrapper(render_dashboard)

