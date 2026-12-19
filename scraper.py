#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Somonix Family VPN - subscription builder.

1. Downloads public free V2Ray/VLESS config lists from well-known GitHub repos.
2. Keeps only vless:// configs with security=reality or security=tls.
3. Removes every server hosted on a Russian IP (by RU CIDR ranges) or a .ru domain.
4. TCP-pings the remaining servers and keeps the fastest 15-20 alive ones.
5. Renames them "Somoni Xonavoda N" with the TJ flag and writes a Base64
   subscription to sub.txt.
"""

import base64
import concurrent.futures
import ipaddress
import os
import random
import re
import socket
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# --------------------------------------------------------------------------- config

SOURCES = [
    # Large, actively refreshed VLESS collectors
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/vless",
    "https://raw.githubusercontent.com/mfuu/FreeProxies/master/sub",
    "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
    "https://raw.githubusercontent.com/mirrorrepomagic/free-v2ray-public-list/main/V2Ray-Config-By-EbraSha.txt",
    # Additional public free-config lists
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
]

RU_CIDR_URLS = [
    "https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv4/ru.cidr",
    "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ru/ipv4-aggregated.txt",
    "https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone",
]
RU_CIDR_FILE = "ru_cidr.txt"

# Last-resort well-known Russian ranges, only used if every RU list source fails.
FALLBACK_RU_CIDRS = [
    "77.88.0.0/18", "87.250.224.0/19", "95.108.128.0/17", "213.180.192.0/19",
    "5.255.192.0/18", "37.9.64.0/18", "93.158.128.0/18", "194.186.0.0/16",
]

TARGET_SERVERS = 20          # how many fastest servers to keep (15-20 range)
MIN_GOOD_SERVERS = 15
MAX_CANDIDATES = 1000        # cap on configs that get DNS + ping tested
DNS_WORKERS = 96
PING_WORKERS = 160
FETCH_WORKERS = 6
DNS_DEADLINE = 90.0          # seconds for the whole DNS stage
TCP_TIMEOUT = 2.0            # seconds per TCP connect
HTTP_TIMEOUT = 35            # seconds per source fetch
UA = "Mozilla/5.0 (compatible; SomonixFamilyVPN/1.0; +https://github.com/)"

OUTPUT_FILE = "sub.txt"
DISPLAY_NAME = "\U0001F1F9\U0001F1EF Somoni \u0425\u043e\u043d\u0430\u0432\u043e\u0434\u0430"

VLESS_RE = re.compile(r"vless://[^\s\"'<>]+")
RU_SUFFIXES = (".ru", ".su", ".xn--p1ai")

# --------------------------------------------------------------------------- helpers


def log(msg):
    stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[{stamp}] {msg}", flush=True)


def fetch(url, timeout=HTTP_TIMEOUT):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def decode_bytes(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("utf-8", "ignore")


def maybe_base64(text):
    """Subscription bodies are often Base64-encoded; decode when needed."""
    stripped = text.strip()
    if "://" in stripped:
        return text
    compact = re.sub(r"\s+", "", stripped)
    if len(compact) < 40:
        return text
    compact = compact.replace("-", "+").replace("_", "/")
    compact += "=" * (-len(compact) % 4)
    try:
        decoded = base64.b64decode(compact, validate=False).decode("utf-8", "ignore")
    except Exception:
        return text
    return decoded if "://" in decoded else text


class RuBlocklist:
    """Fast IPv4 membership test for Russian allocations."""

    def __init__(self, cidrs):
        nets = []
        for raw in cidrs:
            raw = raw.strip()
            if not raw or raw.startswith("#"):
                continue
            try:
                net = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                continue
            if net.version == 4:
                nets.append(net)
        nets = list(ipaddress.collapse_addresses(nets))
        self._ranges = sorted(
            (int(net.network_address), int(net.broadcast_address)) for net in nets
        )

    def __bool__(self):
        return bool(self._ranges)

    def contains(self, ip_str):
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        if addr.version != 4:
            return False
        x = int(addr)
        ranges = self._ranges
        lo, hi = 0, len(ranges) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            start, end = ranges[mid]
            if x < start:
                hi = mid - 1
            elif x > end:
                lo = mid + 1
            else:
                return True
        return False


def load_ru_blocklist():
    cidrs = []
    # 1) cached snapshot committed in the repo
    if os.path.isfile(RU_CIDR_FILE):
        try:
            with open(RU_CIDR_FILE, "r", encoding="utf-8", errors="ignore") as f:
                cidrs = [line.strip() for line in f if line.strip()]
            if cidrs:
                log(f"RU ranges loaded from {RU_CIDR_FILE}: {len(cidrs)} entries")
            else:
                cidrs = []
        except OSError:
            cidrs = []

    # 2) fresh remote lists
    if not cidrs:
        for url in RU_CIDR_URLS:
            try:
                text = decode_bytes(fetch(url, timeout=25))
                found = []
                for line in text.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        ipaddress.ip_network(line, strict=False)
                        found.append(line)
                    except ValueError:
                        continue
                if len(found) >= 100:
                    cidrs = found
                    log(f"RU ranges fetched from {url}: {len(found)} entries")
                    try:
                        with open(RU_CIDR_FILE, "w", encoding="utf-8", newline="\n") as f:
                            f.write("\n".join(found) + "\n")
                    except OSError:
                        pass
                    break
            except Exception as exc:
                log(f"WARNING: RU list source failed ({url}): {exc}")

    if not cidrs:
        log("WARNING: using built-in fallback RU ranges")
        cidrs = list(FALLBACK_RU_CIDRS)

    block = RuBlocklist(cidrs)
    log(f"RU blocklist ready: {len(cidrs)} CIDRs")
    if not block:
        log("WARNING: RU blocklist is empty!")
    return block


def is_ru_hostname(host):
    h = host.lower().rstrip(".")
    if h.endswith(RU_SUFFIXES):
        return True
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        pass
    try:
        h_idna = h.encode("idna").decode("ascii")
    except Exception:
        h_idna = h
    return h_idna.endswith(RU_SUFFIXES)


def is_public_v4(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return addr.version == 4 and addr.is_global


def parse_vless(url):
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme.lower() != "vless" or not parts.username:
            return None
        host = parts.hostname
        if not host:
            return None
        try:
            port = parts.port or 443
        except ValueError:
            return None
        if not (0 < port < 65536):
            return None
        qs = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        security = ((qs.get("security") or [""])[0] or "").lower()
        if security not in ("tls", "reality"):
            return None
        return {"url": url, "host": host, "port": port, "security": security}
    except Exception:
        return None


def resolve_host(host):
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({info[4][0] for info in infos})


def tcp_ping(ip, port, timeout=TCP_TIMEOUT):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    started = time.perf_counter()
    try:
        sock.connect((ip, port))
        return (time.perf_counter() - started) * 1000.0
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def collect_vless_urls():
    def load(url):
        try:
            raw = fetch(url)
            text = maybe_base64(decode_bytes(raw))
            return url, VLESS_RE.findall(text), None
        except Exception as exc:  # noqa: BLE001 - one bad source must not kill the run
            return url, [], exc

    urls = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=FETCH_WORKERS) as pool:
        for url, found, err in pool.map(load, SOURCES):
            name = "/".join(url.split("/")[3:5])
            if err is not None:
                log(f"source failed: {name} ({err})")
                continue
            log(f"source ok: {name} -> {len(found)} vless lines")
            urls.extend(found)
    return urls


# --------------------------------------------------------------------------- main


def main():
    started = time.time()
    log("Somonix Family VPN scraper started")

    block = load_ru_blocklist()

    # 1) collect + parse + basic filters
    raw_urls = collect_vless_urls()
    log(f"raw vless urls collected: {len(raw_urls)}")

    candidates = {}
    seen = set()
    for raw in raw_urls:
        cfg = parse_vless(raw.strip())
        if not cfg:
            continue
        if is_ru_hostname(cfg["host"]):
            continue
        key = cfg["url"].split("#", 1)[0]
        if key in seen:
            continue
        seen.add(key)
        candidates[key] = cfg

    log(f"unique vless tls/reality configs (non-.ru): {len(candidates)}")
    if not candidates:
        log("ERROR: no candidate configs found; keeping the old sub.txt")
        return 1

    items = list(candidates.values())
    random.shuffle(items)
    items = items[:MAX_CANDIDATES]

    # 2) split literal IPs from hostnames
    host_literal = []   # (cfg, ip)
    host_domains = []   # cfg
    for cfg in items:
        try:
            addr = ipaddress.ip_address(cfg["host"])
        except ValueError:
            addr = None
        if addr is not None:
            if addr.version != 4 or not addr.is_global:
                continue
            if block.contains(str(addr)):
                continue
            host_literal.append((cfg, str(addr)))
        else:
            host_domains.append(cfg)
    log(f"literal-IP candidates kept: {len(host_literal)}; hostnames to resolve: {len(host_domains)}")

    # 3) resolve hostnames concurrently (bounded by DNS_DEADLINE)
    resolved_map = {}
    if host_domains:
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=DNS_WORKERS)
        future_map = {executor.submit(resolve_host, cfg["host"]): cfg for cfg in host_domains}
        try:
            for fut in concurrent.futures.as_completed(future_map, timeout=DNS_DEADLINE):
                cfg = future_map[fut]
                try:
                    ips = fut.result()
                except Exception:
                    ips = []
                if ips:
                    resolved_map[id(cfg)] = ips
        except concurrent.futures.TimeoutError:
            log("WARNING: DNS deadline reached, continuing with already-resolved hosts")
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    ru_dropped = 0
    for cfg in host_domains:
        ips = [ip for ip in resolved_map.get(id(cfg), []) if is_public_v4(ip)]
        if not ips:
            continue
        # strict: drop the whole host if ANY of its resolved IPs is Russian
        if any(block.contains(ip) for ip in ips):
            ru_dropped += 1
            continue
        host_literal.append((cfg, ips[0]))

    log(f"after RU IP filter: {len(host_literal)} candidates left (dropped {ru_dropped} RU-resolved hosts)")

    # 4) TCP ping everything that survived
    results = []
    if host_literal:
        log(f"TCP-pinging {len(host_literal)} servers (timeout {TCP_TIMEOUT}s)...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=PING_WORKERS) as pool:
            future_map = {
                pool.submit(tcp_ping, ip, cfg["port"]): (cfg, ip) for cfg, ip in host_literal
            }
            for fut in concurrent.futures.as_completed(future_map):
                cfg, ip = future_map[fut]
                try:
                    ms = fut.result()
                except Exception:
                    ms = None
                if ms is not None:
                    results.append((ms, cfg, ip))

    results.sort(key=lambda item: item[0])
    log(f"alive (TCP connect ok): {len(results)}")
    if not results:
        log("ERROR: no alive servers found; keeping the old sub.txt")
        return 1

    # 5) pick the fastest unique endpoints
    selected = []
    seen_endpoints = set()
    for ms, cfg, ip in results:
        endpoint = (ip, cfg["port"])
        if endpoint in seen_endpoints:
            continue
        seen_endpoints.add(endpoint)
        selected.append((ms, cfg, ip))
        if len(selected) >= TARGET_SERVERS:
            break

    if len(selected) < MIN_GOOD_SERVERS:
        log(f"WARNING: only {len(selected)} alive servers (target {MIN_GOOD_SERVERS}-{TARGET_SERVERS})")

    # 6) rename + encode
    out_lines = []
    for idx, (ms, cfg, ip) in enumerate(selected, start=1):
        name = f"{DISPLAY_NAME} {idx}"
        base = cfg["url"].split("#", 1)[0]
        renamed = base + "#" + urllib.parse.quote(name, safe="")
        out_lines.append(renamed)
        log(f"#{idx:02d}  {ms:7.0f} ms  {cfg['security']:7s}  {cfg['host']}:{cfg['port']}")

    content = "\n".join(out_lines)
    encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
    tmp_file = OUTPUT_FILE + ".tmp"
    with open(tmp_file, "w", encoding="ascii", newline="\n") as f:
        f.write(encoded)
    os.replace(tmp_file, OUTPUT_FILE)

    log(
        f"wrote {OUTPUT_FILE}: {len(out_lines)} servers, "
        f"{len(encoded)} base64 chars, {time.time() - started:.1f}s total"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
