import curses
from datetime import datetime
import ipaddress
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import requests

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
    """Filters out private, loopback, and multicast (e.g. 239.255.255.250) IPs."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_global and not ip_obj.is_multicast
    except ValueError:
        return False

def parse_tls_sni(payload):
    """Extracts the Server Name Indication (SNI) hostname from a raw TLS ClientHello payload."""
    try:
        # TLS Handshake (0x16) and ClientHello (0x01)
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None

        pos = 43  # Skip Record Header (5) + Handshake Header (4) + Version (2) + Random (32)
        if pos >= len(payload):
            return None

        # Skip Session ID
        session_id_len = payload[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(payload):
            return None

        # Skip Cipher Suites
        cipher_suites_len = int.from_bytes(payload[pos : pos + 2], "big")
        pos += 2 + cipher_suites_len
        if pos + 1 > len(payload):
            return None

        # Skip Compression Methods
        comp_methods_len = payload[pos]
        pos += 1 + comp_methods_len
        if pos + 2 > len(payload):
            return None

        # Read Extensions Length
        extensions_len = int.from_bytes(payload[pos : pos + 2], "big")
        pos += 2
        end_ext = min(len(payload), pos + extensions_len)

        while pos + 4 <= end_ext:
            ext_type = int.from_bytes(payload[pos : pos + 2], "big")
            ext_len = int.from_bytes(payload[pos + 2 : pos + 4], "big")
            pos += 4

            # Extension 0x0000 is Server Name Indication (SNI)
            if ext_type == 0x0000 and pos + ext_len <= end_ext:
                sni_pos = pos + 2  # Skip SNI list length
                while sni_pos + 3 <= pos + ext_len:
                    name_type = payload[sni_pos]
                    name_len = int.from_bytes(
                        payload[sni_pos + 1 : sni_pos + 3], "big"
                    )
                    sni_pos += 3
                    if name_type == 0x00 and sni_pos + name_len <= pos + ext_len:
                        return payload[sni_pos : sni_pos + name_len].decode(
                            "utf-8", errors="ignore"
                        )
                    sni_pos += name_len
            pos += ext_len
    except Exception:
        pass
    return None

def parse_dns_answers(payload):
    """Extracts (domain_name, resolved_ipv4) pairs from a raw UDP DNS response packet."""
    results = []
    try:
        if len(payload) < 12:
            return results
        flags = int.from_bytes(payload[2:4], "big")
        if (flags & 0x8000) == 0:  # Not a DNS response
            return results

        qdcount = int.from_bytes(payload[4:6], "big")
        ancount = int.from_bytes(payload[6:8], "big")
        if ancount == 0:
            return results

        def read_name(offset):
            labels = []
            jumped = False
            max_jumps = 10
            jumps = 0
            orig_offset = offset
            while offset < len(payload):
                length = payload[offset]
                if length == 0:
                    offset += 1
                    break
                if (length & 0xC0) == 0xC0:
                    if offset + 1 >= len(payload):
                        break
                    ptr = ((length & 0x3F) << 8) | payload[offset + 1]
                    if not jumped:
                        orig_offset = offset + 2
                    offset = ptr
                    jumped = True
                    jumps += 1
                    if jumps > max_jumps:
                        break
                else:
                    offset += 1
                    labels.append(
                        payload[offset : offset + length].decode(
                            "utf-8", errors="ignore"
                        )
                    )
                    offset += length
            return ".".join(labels), (orig_offset if jumped else offset)

        pos = 12
        for _ in range(qdcount):
            _, pos = read_name(pos)
            pos += 4  # QTYPE + QCLASS

        for _ in range(ancount):
            if pos >= len(payload):
                break
            rr_name, pos = read_name(pos)
            if pos + 10 > len(payload):
                break
            rr_type = int.from_bytes(payload[pos : pos + 2], "big")
            rdlength = int.from_bytes(payload[pos + 8 : pos + 10], "big")
            pos += 10
            if rr_type == 1 and rdlength == 4 and pos + 4 <= len(payload):  # Type A (IPv4)
                ip_str = ".".join(str(b) for b in payload[pos : pos + 4])
                if rr_name:
                    results.append((rr_name.lower(), ip_str))
            pos += rdlength
    except Exception:
        pass
    return results

def sni_and_dns_sniffer(domain_cache, flows, lock, stop_event):
    """Passively inspects raw packets to map destination IPs to TLS SNI & DNS hostnames."""
    try:
        sock = socket.socket(
            socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003)
        )
        sock.settimeout(1.0)
    except Exception:
        return

    try:
        while not stop_event.is_set():
            try:
                raw_data, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue

            if len(raw_data) < 34:
                continue

            eth_proto = int.from_bytes(raw_data[12:14], "big")
            if eth_proto == 0x0800:  # Standard Ethernet IPv4
                ip_offset = 14
            elif len(raw_data) >= 36 and int.from_bytes(raw_data[14:16], "big") == 0x0800:
                ip_offset = 16  # Linux cooked capture (SLL)
            else:
                continue

            ihl = (raw_data[ip_offset] & 0x0F) * 4
            if len(raw_data) < ip_offset + ihl:
                continue

            proto = raw_data[ip_offset + 9]
            src_ip = ".".join(str(b) for b in raw_data[ip_offset + 12 : ip_offset + 16])
            dst_ip = ".".join(str(b) for b in raw_data[ip_offset + 16 : ip_offset + 20])
            l4_offset = ip_offset + ihl

            # TCP (6): Look for TLS ClientHello SNI on outbound port 443
            if proto == 6 and len(raw_data) >= l4_offset + 20:
                dst_port = int.from_bytes(raw_data[l4_offset + 2 : l4_offset + 4], "big")
                tcp_hdr_len = ((raw_data[l4_offset + 12] >> 4) & 0x0F) * 4
                payload = raw_data[l4_offset + tcp_hdr_len :]
                if dst_port == 443 and payload:
                    sni = parse_tls_sni(payload)
                    if sni:
                        with lock:
                            domain_cache[dst_ip] = sni
                            for f_key, f_val in flows.items():
                                if f_key[1] == dst_ip:
                                    f_val["domain"] = sni

            # UDP (17): Look for DNS A-record responses from port 53
            elif proto == 17 and len(raw_data) >= l4_offset + 8:
                src_port = int.from_bytes(raw_data[l4_offset : l4_offset + 2], "big")
                payload = raw_data[l4_offset + 8 :]
                if src_port == 53 and payload:
                    for domain, resolved_ip in parse_dns_answers(payload):
                        with lock:
                            if resolved_ip not in domain_cache:
                                domain_cache[resolved_ip] = domain
                            for f_key, f_val in flows.items():
                                if f_key[1] == resolved_ip and not f_val["domain"]:
                                    f_val["domain"] = domain
    finally:
        sock.close()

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

def fetch_geolocation(ip_str):
    """Fetches geolocation with zero API keys (IPinfo public endpoint + ip-api.com fallback)."""
    # 1. Try IPinfo's free unauthenticated JSON endpoint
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

def background_enrichment(lookup_queue, flows, geo_cache, lock):
    """Resolves geolocation & local process names asynchronously."""
    while True:
        flow_key, src_port = lookup_queue.get()
        if flow_key is None:
            break

        _, dst_ip, dst_port = flow_key

        if dst_ip not in geo_cache:
            geo_cache[dst_ip] = fetch_geolocation(dst_ip)

        service = identify_service(dst_ip, dst_port, src_port)

        with lock:
            if flow_key in flows:
                flows[flow_key]["geo"] = geo_cache[dst_ip]
                flows[flow_key]["service"] = service

        lookup_queue.task_done()

def packet_sniffer(flows, domain_cache, lookup_queue, lock, stop_event):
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
                    flows[flow_key]["packets"] += 1
                    flows[flow_key]["last_seen"] = now_str
                    if not flows[flow_key]["domain"] and dst_ip in domain_cache:
                        flows[flow_key]["domain"] = domain_cache[dst_ip]
                else:
                    flows[flow_key] = {
                        "proto": proto,
                        "ip": dst_ip,
                        "port": dst_port,
                        "packets": 1,
                        "last_seen": now_str,
                        "service": PORT_SERVICES.get(
                            dst_port, f"Port {dst_port}"
                        ),
                        "domain": domain_cache.get(dst_ip, ""),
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

    flows = {}
    geo_cache = {}
    domain_cache = {}
    lock = threading.Lock()
    lookup_queue = queue.Queue()
    stop_event = threading.Event()

    threads = [
        threading.Thread(
            target=packet_sniffer,
            args=(flows, domain_cache, lookup_queue, lock, stop_event),
            daemon=True,
        ),
        threading.Thread(
            target=sni_and_dns_sniffer,
            args=(domain_cache, flows, lock, stop_event),
            daemon=True,
        ),
        threading.Thread(
            target=background_enrichment,
            args=(lookup_queue, flows, geo_cache, lock),
            daemon=True,
        ),
    ]
    for t in threads:
        t.start()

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
                sorted_flows = sorted(
                    flows.values(), key=lambda x: x["last_seen"], reverse=True
                )
                total_packets = sum(f["packets"] for f in sorted_flows)
                unique_ips = len({f["ip"] for f in sorted_flows})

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

            if height > 3:
                header = (
                    f"{'PROTO':<5} | {'DESTINATION (IP:PORT)':<21} | {'PKTS':>5} | "
                    f"{'TIME':<8} | {'SERVICE / TUNNEL':<27} | {'HOSTNAME / SNI':<26} | {'GEOLOCATION & ASN'}"
                )
                stdscr.addstr(3, 0, header[: width - 1], curses.A_BOLD)
                stdscr.addstr(4, 0, ("-" * (width - 1))[: width - 1])

            max_rows = max(0, height - 6)
            if scroll_offset > max(0, len(sorted_flows) - max_rows):
                scroll_offset = max(0, len(sorted_flows) - max_rows)

            visible_flows = sorted_flows[
                scroll_offset : scroll_offset + max_rows
            ]
            for idx, item in enumerate(visible_flows):
                row_y = 5 + idx
                if row_y >= height - 1:
                    break

                dest = f"{item['ip']}:{item['port']}"
                svc = item["service"][:27]
                dom = (item["domain"] or "-")[:26]
                line = (
                    f"{item['proto']:<5} | {dest:<21} | {item['packets']:>5} | "
                    f"{item['last_seen']:<8} | {svc:<27} | {dom:<26} | {item['geo']}"
                )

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
        print("[-] Run with root privileges: sudo ./run.sh")
        sys.exit(1)

    ensure_tools()
    curses.wrapper(render_dashboard)
