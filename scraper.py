#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SOMONIX VPN server list builder (VLESS Reality only).

1. Downloads public free VLESS config lists from active GitHub repositories.
2. Keeps ONLY vless:// configs with security=reality and a non-empty pbk=
   (Reality public key). All TLS, WS, XHTTP and other non-Reality configs
   are rejected.
3. Resolves hosts and removes every server hosted on a Russian IP (RU CIDR +
   GeoIP country code) or a .ru / .su / .xn--p1ai domain. Decoy configs that
   point at big public websites or CDN edge IPs (Cloudflare / Akamai / Fastly)
   are also rejected, because they cannot terminate VLESS Reality.
4. Measures TCP connect time with several attempts and ranks by latency,
   jitter and stability.
5. Looks up the real country of every IP via ip-api.com/batch and names
   servers like "🇩🇪 Германия 1", "🇳🇱 Нидерланды 1", "🇫🇮 Финляндия 1", ...
6. Keeps the 25 fastest stable non-Russian VLESS Reality servers and writes
   sub.txt with "#profile-title: SOMONIX VPN".
"""

import base64
import concurrent.futures
import ipaddress
import json
import os
import random
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone

# Make emoji / Cyrillic logging safe on Windows consoles with legacy code pages.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# --------------------------------------------------------------------------- config

SOURCES = [
    # Large, actively refreshed VLESS Reality collectors
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/vless.txt",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/MustafaBaqer/VestraNet-Nodes/main/protocols/vless.txt",
    "https://raw.githubusercontent.com/wa3duck/freenodes/main/output/v2ray.txt",
    "https://raw.githubusercontent.com/cbusifabcap/daily_free_vpn/main/Z.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
    # Additional public Reality sources
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/vless.txt",
    "https://raw.githubusercontent.com/rzashakeri/v2ray-configs/main/configs/vless.txt",
    "https://raw.githubusercontent.com/hussaroff/lte-universal-checked/main/whitelist.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
    "https://raw.githubusercontent.com/Andrejewild/happ-v2rayng-configs/main/sub.txt",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/mirrorrepomagic/free-v2ray-public-list/main/V2Ray-Config-By-EbraSha.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/vless",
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

TARGET_SERVERS = 25
MIN_GOOD_SERVERS = 15
MAX_CANDIDATES = 1600          # cap on configs that get DNS + TCP tested
DNS_WORKERS = 96
PING_WORKERS = 224
FETCH_WORKERS = 8
DNS_DEADLINE = 75.0            # seconds for the whole DNS stage
PING_ATTEMPTS = 3              # TCP connect attempts per endpoint
PING_PAUSE = 0.12              # pause between attempts, seconds
TCP_TIMEOUT = 1.6              # seconds per TCP connect attempt
HTTP_TIMEOUT = 45              # seconds per source fetch
GEO_BATCH_SIZE = 100           # ip-api.com/batch limit per request
UA = "Mozilla/5.0 (compatible; SomonixVPN/2.0; +https://github.com/)"

OUTPUT_FILE = "sub.txt"
PROFILE_TITLE = "SOMONIX VPN"
UPDATE_INTERVAL_HOURS = 2
SUPPORT_URL = "https://t.me/somonix_vpn_bot"
WEB_PAGE_URL = "https://man2010m21-hash.github.io/somonix-family-vpn/"

IPAPI_BATCH_URL = "http://ip-api.com/batch?fields=status,country,countryCode,query,as&lang=ru"
IPWHO_URL = "https://ipwho.is/{ip}?fields=success,country,country_code,connection"

VLESS_RE = re.compile(r"vless://[^\s\"'<>]+")
RU_SUFFIXES = (".ru", ".su", ".xn--p1ai")

# Reality works over TCP, gRPC and raw; WS/XHTTP-style CDN transports
# (which do not work in Russia) are rejected, along with anything unknown.
ALLOWED_REALITY_TRANSPORTS = {"", "tcp", "raw", "grpc"}

# Decoy configs in public lists point at famous websites instead of a private
# VPS; such hosts can never run a VLESS Reality server.
FAKE_HOST_SUFFIXES = (
    "microsoft.com", "windows.com", "office.com", "microsoftonline.com",
    "apple.com", "icloud.com", "google.com", "youtube.com", "gstatic.com",
    "googleapis.com", "cloudflare.com", "amazon.com", "github.com",
    "githubusercontent.com", "facebook.com", "instagram.com", "whatsapp.com",
    "telegram.org", "t.me", "twitter.com", "x.com", "netflix.com",
    "akamai.com", "akamaized.net", "akamaihd.net", "fastly.com", "fastly.net",
    "yahoo.com", "bing.com", "live.com", "adobe.com", "oracle.com", "ibm.com",
    "cloudfront.net", "vercel.app", "vercel.com", "netlify.app", "pages.dev",
    "workers.dev", "jsdelivr.net", "unpkg.com",
)

# Cloudflare edge ranges: CDN proxies cannot terminate VLESS Reality.
CDN_CIDRS = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
CDN_ASN_RE = re.compile(r"\bas(?:13335|209242|16625|20940|34164|54113)\b", re.I)

# Short Russian country names for common proxy locations (keeps names under 30 chars).
COUNTRY_RU = {
    "AD": "Андорра", "AE": "ОАЭ", "AF": "Афганистан", "AL": "Албания",
    "AM": "Армения", "AR": "Аргентина", "AT": "Австрия", "AU": "Австралия",
    "AZ": "Азербайджан", "BA": "Босния", "BD": "Бангладеш", "BE": "Бельгия",
    "BG": "Болгария", "BH": "Бахрейн", "BR": "Бразилия", "BY": "Беларусь",
    "CA": "Канада", "CH": "Швейцария", "CL": "Чили", "CN": "Китай",
    "CO": "Колумбия", "CR": "Коста-Рика", "CY": "Кипр", "CZ": "Чехия",
    "DE": "Германия", "DK": "Дания", "EE": "Эстония", "EG": "Египет",
    "ES": "Испания", "FI": "Финляндия", "FR": "Франция", "GB": "Великобритания",
    "GE": "Грузия", "GR": "Греция", "HK": "Гонконг", "HR": "Хорватия",
    "HU": "Венгрия", "ID": "Индонезия", "IE": "Ирландия", "IL": "Израиль",
    "IN": "Индия", "IQ": "Ирак", "IR": "Иран", "IS": "Исландия",
    "IT": "Италия", "JO": "Иордания", "JP": "Япония", "KE": "Кения",
    "KG": "Кыргызстан", "KR": "Южная Корея", "KW": "Кувейт", "KZ": "Казахстан",
    "LA": "Лаос", "LT": "Литва", "LU": "Люксембург", "LV": "Латвия",
    "MD": "Молдова", "ME": "Черногория", "MK": "Северная Македония", "MM": "Мьянма",
    "MN": "Монголия", "MO": "Макао", "MX": "Мексика", "MY": "Малайзия",
    "NG": "Нигерия", "NL": "Нидерланды", "NO": "Норвегия", "NP": "Непал",
    "NZ": "Новая Зеландия", "OM": "Оман", "PA": "Панама", "PE": "Перу",
    "PH": "Филиппины", "PK": "Пакистан", "PL": "Польша", "PT": "Португалия",
    "QA": "Катар", "RO": "Румыния", "RS": "Сербия", "SA": "Саудовская Аравия",
    "SE": "Швеция", "SG": "Сингапур", "SI": "Словения", "SK": "Словакия",
    "SM": "Сан-Марино", "TH": "Таиланд", "TJ": "Таджикистан", "TR": "Турция",
    "TW": "Тайвань", "UA": "Украина", "US": "США", "UZ": "Узбекистан",
    "VN": "Вьетнам", "ZA": "ЮАР",
}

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
    """Source lists are often Base64-encoded; decode when needed."""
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


def is_fake_hostname(host):
    h = host.lower().rstrip(".")
    try:
        h = h.encode("idna").decode("ascii")
    except Exception:
        pass
    for suffix in FAKE_HOST_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return True
    return False


def is_cdn_as(as_text):
    text = (as_text or "").lower()
    if CDN_ASN_RE.search(text):
        return True
    return any(marker in text for marker in ("cloudflare", "akamai", "fastly"))


def is_public_v4(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return addr.version == 4 and addr.is_global


def parse_vless(url):
    """Return (cfg, None) for a strict VLESS Reality link, else (None, reason)."""
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme.lower() != "vless":
            return None, "not-vless"
        if not parts.username:
            return None, "no-uuid"
        host = parts.hostname
        if not host:
            return None, "no-host"
        try:
            port = parts.port or 443
        except ValueError:
            return None, "bad-port"
        if not (0 < port < 65536):
            return None, "bad-port"
        qs = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        security = ((qs.get("security") or [""])[0] or "").strip().lower()
        if security != "reality":
            return None, f"security={security or 'none'}"
        pbk = ((qs.get("pbk") or [""])[0] or "").strip()
        if not pbk:
            return None, "no-pbk"
        transport = ((qs.get("type") or [""])[0] or "").strip().lower()
        if transport not in ALLOWED_REALITY_TRANSPORTS:
            return None, f"transport={transport or '?'}"
        return {
            "url": url,
            "host": host,
            "port": port,
            "security": "reality",
            "pbk": pbk,
            "transport": transport or "tcp",
        }, None
    except Exception:
        return None, "parse-error"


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


def measure_tcp(ip, port, attempts=PING_ATTEMPTS, timeout=TCP_TIMEOUT, pause=PING_PAUSE):
    """Run several TCP handshakes; return (score, median_ms, ok_count, jitter)."""
    samples = []
    for i in range(attempts):
        ms = tcp_ping(ip, port, timeout)
        if ms is not None:
            samples.append(ms)
        if i + 1 < attempts:
            time.sleep(pause)
    if not samples:
        return None
    samples.sort()
    mid = len(samples) // 2
    if len(samples) % 2:
        median = samples[mid]
    else:
        median = (samples[mid - 1] + samples[mid]) / 2.0
    jitter = (samples[-1] - samples[0]) if len(samples) > 1 else 0.0
    fails = attempts - len(samples)
    # A single lucky handshake out of three is not trustworthy.
    instability = 0.0 if len(samples) >= 2 else 1500.0
    score = median + 0.4 * jitter + fails * 350.0 + instability
    return score, median, len(samples), jitter


def clean_country_name(raw):
    return re.sub(r"\s+", " ", (raw or "").strip())


def country_label(country_code, fallback_name):
    code = (country_code or "").upper()
    name = COUNTRY_RU.get(code) or clean_country_name(fallback_name) or code
    return name


def flag_emoji(country_code):
    code = (country_code or "").upper()
    if len(code) != 2 or not code.isalpha():
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(ch) - 65) for ch in code)


def server_name(country_code, fallback_name, number):
    flag = flag_emoji(country_code)
    label = country_label(country_code, fallback_name)
    suffix = f" {number}"
    # Happ shows up to 30 characters for a server title.
    max_label = max(3, 30 - len(flag) - 1 - len(suffix))
    if len(label) > max_label:
        label = label[: max(1, max_label - 1)].rstrip() + "…"
    return f"{flag} {label}{suffix}"


def _ipapi_batch(ips):
    out = {}
    payload = json.dumps([{"query": ip} for ip in ips]).encode("utf-8")
    headers = {
        "User-Agent": UA,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    for attempt in range(3):
        req = urllib.request.Request(
            IPAPI_BATCH_URL, data=payload, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                rows = json.loads(resp.read().decode("utf-8", "ignore"))
            for row in rows:
                if not isinstance(row, dict):
                    continue
                ip = row.get("query") or ""
                cc = (row.get("countryCode") or "").upper()
                if row.get("status") == "success" and ip and cc:
                    as_text = clean_country_name(row.get("as") or "")
                    out[ip] = (cc, clean_country_name(row.get("country") or ""), as_text)
            return out
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                ttl = 5
                try:
                    ttl = int(exc.headers.get("X-Ttl") or 5)
                except Exception:
                    pass
                log(f"ip-api rate limit, waiting {ttl}s...")
                time.sleep(max(1, min(ttl, 65)) + 1)
            else:
                time.sleep(1.5 * (attempt + 1))
        except Exception:
            time.sleep(1.5 * (attempt + 1))
    return out


def _ipwho_lookup(ip):
    url = IPWHO_URL.format(ip=urllib.parse.quote(ip))
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            row = json.loads(resp.read().decode("utf-8", "ignore"))
        cc = (row.get("country_code") or "").upper()
        if row.get("success") and cc:
            conn = row.get("connection") or {}
            as_text = clean_country_name(
                " ".join(
                    part for part in (
                        ("AS" + str(conn.get("asn"))) if conn.get("asn") else "",
                        conn.get("org") or conn.get("isp") or "",
                    ) if part
                )
            )
            return ip, (cc, clean_country_name(row.get("country") or ""), as_text)
    except Exception:
        pass
    return ip, None


def lookup_countries(ips):
    """Resolve real country for each IP: ip-api.com/batch first, ipwho.is as fallback."""
    unique = []
    seen = set()
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            unique.append(ip)

    result = {}
    for start in range(0, len(unique), GEO_BATCH_SIZE):
        chunk = unique[start:start + GEO_BATCH_SIZE]
        result.update(_ipapi_batch(chunk))
        if start + GEO_BATCH_SIZE < len(unique):
            time.sleep(4.5)  # stay under ip-api free limit (15 requests / minute)

    missing = [ip for ip in unique if ip not in result]
    if missing:
        log(f"ip-api returned no country for {len(missing)} IPs; trying ipwho.is fallback")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for ip, info in pool.map(_ipwho_lookup, missing):
                if info:
                    result[ip] = info
    return result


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
    log("SOMONIX VPN Reality server list builder started")

    block = load_ru_blocklist()

    # 1) collect + parse + strict Reality-only filters
    raw_urls = collect_vless_urls()
    log(f"raw vless links collected: {len(raw_urls)}")

    candidates = {}
    seen = set()
    rejected = Counter()
    ru_hosts = 0
    for raw in raw_urls:
        cfg, reason = parse_vless(raw.strip())
        if cfg is None:
            rejected[reason] += 1
            continue
        if is_ru_hostname(cfg["host"]):
            ru_hosts += 1
            continue
        if is_fake_hostname(cfg["host"]):
            rejected["fake-host"] += 1
            continue
        key = cfg["url"].split("#", 1)[0]
        if key in seen:
            continue
        seen.add(key)
        candidates[key] = cfg

    top_reasons = ", ".join(f"{name}={count}" for name, count in rejected.most_common(8))
    log(f"strict Reality filter rejected: {top_reasons}")
    log(f"unique VLESS Reality (pbk) configs (non-.ru): {len(candidates)} (dropped {ru_hosts} .ru hosts)")
    if not candidates:
        log("ERROR: no Reality candidates found; keeping the old sub.txt")
        return 1

    items = list(candidates.values())
    random.shuffle(items)
    items = items[:MAX_CANDIDATES]

    # 2) split literal IPs from hostnames
    cdn_block = RuBlocklist(CDN_CIDRS)
    cdn_dropped = 0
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
            if cdn_block.contains(str(addr)):
                cdn_dropped += 1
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
        # CDN edge IPs (Cloudflare etc.) cannot terminate VLESS Reality
        if any(cdn_block.contains(ip) for ip in ips):
            cdn_dropped += 1
            continue
        host_literal.append((cfg, ips[0]))

    log(
        f"after RU/CDN IP filter: {len(host_literal)} candidates left "
        f"(dropped {ru_dropped} RU-resolved hosts, {cdn_dropped} CDN/Cloudflare hosts)"
    )

    # 4) one config per unique endpoint, then multi-attempt TCP quality test
    endpoint_cfgs = {}
    for cfg, ip in host_literal:
        ep = (ip, cfg["port"])
        prev = endpoint_cfgs.get(ep)
        if prev is None or (prev["security"] != "reality" and cfg["security"] == "reality"):
            endpoint_cfgs[ep] = cfg

    log(f"TCP-testing {len(endpoint_cfgs)} unique endpoints ({PING_ATTEMPTS} attempts each, timeout {TCP_TIMEOUT}s)...")
    measured = []
    if endpoint_cfgs:
        with concurrent.futures.ThreadPoolExecutor(max_workers=PING_WORKERS) as pool:
            future_map = {
                pool.submit(measure_tcp, ip, port): (cfg, ip, port)
                for (ip, port), cfg in endpoint_cfgs.items()
            }
            for fut in concurrent.futures.as_completed(future_map):
                cfg, ip, port = future_map[fut]
                try:
                    res = fut.result()
                except Exception:
                    res = None
                if res is not None:
                    score, median, ok_count, jitter = res
                    measured.append((score, median, ok_count, jitter, cfg, ip))

    measured.sort(key=lambda item: item[0])
    stable = sum(1 for item in measured if item[2] >= 2)
    log(f"alive endpoints (at least 1/3 TCP ok): {len(measured)}; stable (2+/3): {stable}")
    if not measured:
        log("ERROR: no alive servers found; keeping the old sub.txt")
        return 1

    # 5) GeoIP lookup in ranking order, drop anything in Russia, keep the best 25
    selected = []
    geo_dropped_ru = 0
    geo_dropped_cdn = 0
    cursor = 0
    while len(selected) < TARGET_SERVERS and cursor < len(measured):
        chunk = measured[cursor:cursor + GEO_BATCH_SIZE]
        cursor += len(chunk)
        geo = lookup_countries([item[5] for item in chunk])
        for score, median, ok_count, jitter, cfg, ip in chunk:
            info = geo.get(ip)
            if not info:
                continue
            cc = info[0].upper()
            if not cc or cc == "RU":
                geo_dropped_ru += 1
                continue
            as_text = info[2] if len(info) > 2 else ""
            if is_cdn_as(as_text):
                geo_dropped_cdn += 1
                continue
            selected.append((score, median, ok_count, jitter, cfg, ip, cc, info[1]))
            if len(selected) >= TARGET_SERVERS:
                break
        if len(selected) < TARGET_SERVERS and cursor < len(measured):
            log(f"only {len(selected)} servers located so far; checking next batch...")

    if geo_dropped_ru:
        log(f"GeoIP filter dropped {geo_dropped_ru} RU-flagged servers")
    if geo_dropped_cdn:
        log(f"ASN filter dropped {geo_dropped_cdn} CDN (Cloudflare/Akamai/Fastly) servers")
    if not selected:
        log("ERROR: no geo-located non-RU servers found; keeping the old sub.txt")
        return 1
    if len(selected) < MIN_GOOD_SERVERS:
        log(f"WARNING: only {len(selected)} servers selected (target {TARGET_SERVERS})")

    # 6) rename with real country flag + name and write sub.txt
    out_lines = []
    country_counts = {}
    for idx, (score, median, ok_count, jitter, cfg, ip, cc, raw_country) in enumerate(selected, start=1):
        country_counts[cc] = country_counts.get(cc, 0) + 1
        number = country_counts[cc]
        name = server_name(cc, raw_country, number)
        base = cfg["url"].split("#", 1)[0]
        renamed = base + "#" + urllib.parse.quote(name, safe="")
        out_lines.append(renamed)
        log(
            f"#{idx:02d}  {median:6.0f} ms  ok={ok_count}/{PING_ATTEMPTS}  "
            f"reality/{cfg['transport']:5s}  {name}  {ip}:{cfg['port']}"
        )

    # Final safety check: every written link must still be strict VLESS Reality + pbk.
    for line in out_lines:
        check_cfg, check_reason = parse_vless(line)
        if check_cfg is None:
            log(f"ERROR: non-Reality config slipped through ({check_reason}); aborting")
            return 1

    header = [
        f"#profile-title: {PROFILE_TITLE}",
        f"#profile-update-interval: {UPDATE_INTERVAL_HOURS}",
        f"#support-url: {SUPPORT_URL}",
        f"#profile-web-page-url: {WEB_PAGE_URL}",
    ]
    content = "\n".join(header + out_lines) + "\n"
    tmp_file = OUTPUT_FILE + ".tmp"
    with open(tmp_file, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    os.replace(tmp_file, OUTPUT_FILE)

    log(
        f"wrote {OUTPUT_FILE}: {len(out_lines)} servers, "
        f"{len(content.encode('utf-8'))} bytes, {time.time() - started:.1f}s total"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
