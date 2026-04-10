#!/usr/bin/env python3


import argparse
import subprocess
import sys
import re
import time
import json
import textwrap
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime

try:
    import requests
except ImportError:
    print("[!] 'requests' not installed. Run: pip3 install requests")
    sys.exit(1)

try:
    from bs4 import BeautifulSoup
except ImportError:
    print("[!] 'beautifulsoup4' not installed. Run: pip3 install beautifulsoup4")
    sys.exit(1)


# ──────────────────────────────────────────────
# Colour helpers
# ──────────────────────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    GREY   = "\033[90m"
    BLUE   = "\033[94m"
    WHITE  = "\033[97m"


def banner():
    print(f"""
{C.CYAN}{C.BOLD}╔══════════════════════════════════════════════╗
║              [ scytale v.1.1 ]               ║
╚══════════════════════════════════════════════╝{C.RESET}
""")


# ──────────────────────────────────────────────
# Data model
# ──────────────────────────────────────────────
SECURITY_ORDER = {"recommended": 0, "secure": 1, "weak": 2, "insecure": 3, "unknown": 4}


@dataclass
class CipherResult:
    name:        str
    tls_version: str
    bits:        Optional[int]
    security:    str  = "unknown"
    kex_info:    str  = ""
    alerts:      list = field(default_factory=list)  # (strong_text, detail_text) tuples
    raw_api:     dict = field(default_factory=dict)

    @property
    def colour(self):
        return {
            "recommended": C.GREEN,
            "secure":      C.GREEN,
            "weak":        C.YELLOW,
            "insecure":    C.RED,
            "unknown":     C.GREY,
        }.get(self.security, C.GREY)

    @property
    def badge(self):
        return {
            "recommended": "✔ RECOMMENDED",
            "secure":      "✔ SECURE     ",
            "weak":        "⚠ WEAK       ",
            "insecure":    "✘ INSECURE   ",
            "unknown":     "? UNKNOWN    ",
        }.get(self.security, "? UNKNOWN    ")


# ──────────────────────────────────────────────
# sslscan runner
# ──────────────────────────────────────────────
def run_sslscan(target: str, port: int) -> str:
    cmd = ["sslscan", "--iana-names", "--xml=-", f"{target}:{port}"]
    print(f"{C.BLUE}[*]{C.RESET} Running against: {target}:{port}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        print(f"{C.RED}[!]{C.RESET} sslscan not found. Install with: apt install sslscan")
        sys.exit(1)
    except subprocess.TimeoutExpired:
        print(f"{C.RED}[!]{C.RESET} sslscan timed out.")
        sys.exit(1)

    if proc.returncode not in (0, 1):
        print(f"{C.RED}[!]{C.RESET} sslscan error:\n{proc.stderr}")
        sys.exit(1)

    return proc.stdout


# ──────────────────────────────────────────────
# XML parser  (--xml=- output)
# ──────────────────────────────────────────────
def parse_sslscan_xml(xml_data: str) -> list[CipherResult]:
    """Parse XML from sslscan --xml=- and return unique CipherResult list."""
    try:
        root = ET.fromstring(xml_data)
    except ET.ParseError as e:
        print(f"{C.RED}[!]{C.RESET} Failed to parse sslscan XML: {e}")
        sys.exit(1)

    seen    = set()
    results = []

    for cipher_el in root.iter("cipher"):
        if cipher_el.get("status", "") == "disabled":
            continue

        name    = cipher_el.get("cipher", "").strip()
        tls_ver = cipher_el.get("sslversion", "").strip()
        bits    = cipher_el.get("bits", "")
        kex     = cipher_el.get("kx", "")

        if not name or name in seen:
            continue
        seen.add(name)

        results.append(CipherResult(
            name        = name,
            tls_version = tls_ver,
            bits        = int(bits) if bits.isdigit() else None,
            kex_info    = kex,
        ))

    return results


# ──────────────────────────────────────────────
# Fallback: plain-text regex parser
# With --iana-names, plain-text output also uses IANA format
# ──────────────────────────────────────────────
_CIPHER_LINE = re.compile(
    r"(TLSv\d+[\.\d]*|SSLv\d+[\.\d]*)\s+"
    r"(\d+)\s+bits\s+"
    r"((?:TLS|SSL)_\S+)"
)

def parse_sslscan_text(text: str) -> list[CipherResult]:
    seen    = set()
    results = []
    for line in text.splitlines():
        m = _CIPHER_LINE.search(line)
        if m:
            tls_ver, bits, name = m.group(1), int(m.group(2)), m.group(3)
            if name not in seen:
                seen.add(name)
                results.append(CipherResult(name=name, tls_version=tls_ver, bits=bits))
    return results


# ──────────────────────────────────────────────
# ciphersuite.info API
# ──────────────────────────────────────────────
API_BASE   = "https://ciphersuite.info/api/cs"
RATE_LIMIT = 0.4   # seconds between requests


def query_ciphersuite_info(cipher: CipherResult, session: requests.Session) -> None:
    url = f"{API_BASE}/{cipher.name}/"
    try:
        resp = session.get(url, timeout=10)
        if resp.status_code == 404:
            cipher.security = "unknown"
            return
        resp.raise_for_status()
        data = resp.json()

        # Response is a flat dict keyed by the IANA cipher name:
        # { "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA": { "security": "weak", ... } }
        inner = list(data.values())[0] if data else {}

        cipher.security = inner.get("security", "unknown").lower()
        cipher.raw_api  = inner

    except requests.exceptions.RequestException as e:
        print(f"  {C.GREY}[warn]{C.RESET} API request failed for {cipher.name}: {e}")
        cipher.security = "unknown"


def fetch_cipher_alerts(cipher: CipherResult, session: requests.Session) -> None:

    url = f"https://ciphersuite.info/cs/{cipher.name}/"
    try:
        resp = session.get(url, timeout=10)
        resp.raise_for_status()
    except requests.exceptions.RequestException:
        return

    soup = BeautifulSoup(resp.text, "html.parser")

    for div in soup.find_all("div", role="alert"):
        strong = div.find("strong")
        para   = div.find("p")
        if strong and para:
            strong_text = strong.get_text(strip=True).rstrip(":")
            detail_text = para.get_text(strip=True)
            cipher.alerts.append((strong_text, detail_text))
def print_results(ciphers: list[CipherResult], target: str):
    print(f"\n{C.BOLD}{C.WHITE}{'─'*70}{C.RESET}")
    print(f"{C.BOLD}  Results for: {C.CYAN}{target}{C.RESET}")
    print(f"{C.BOLD}{'─'*70}{C.RESET}\n")

    # Group by TLS version
    groups: dict[str, list[CipherResult]] = {}
    for c in ciphers:
        groups.setdefault(c.tls_version, []).append(c)

    for ver in sorted(groups):
        print(f"{C.BOLD}{C.BLUE}  [{ver}]{C.RESET}")
        for c in sorted(groups[ver], key=lambda x: SECURITY_ORDER.get(x.security, 9)):
            bits_str = f"{c.bits}-bit" if c.bits else "   "
            kex_str  = f"  kex={c.kex_info}" if c.kex_info else ""
            print(
                f"  {c.colour}{c.badge}{C.RESET}  "
                f"{C.WHITE}{c.name:<52}{C.RESET}  "
                f"{C.GREY}{bits_str}{kex_str}{C.RESET}"
            )
            # Show scraped alert context for weak/insecure ciphers
            if c.security in ("weak", "insecure") and c.alerts:
                wrap_width   = 80
                prefix       = "      "   # continuation indent aligned under detail text
                for strong_text, detail_text in c.alerts:
                    # First line: |_ YELLOW_LABEL: start of grey detail
                    first_line_prefix = f"  |_ {strong_text}: "
                    available         = wrap_width - len(first_line_prefix)
                    detail_lines      = textwrap.wrap(detail_text, width=wrap_width,
                                                      subsequent_indent=prefix)
                    print(
                        f"  {C.GREY}|_{C.RESET} "
                        f"{C.YELLOW}{strong_text}:{C.RESET} "
                        f"{C.GREY}{detail_lines[0]}{C.RESET}"
                    )
                    for continuation in detail_lines[1:]:
                        print(f"{C.GREY}{continuation}{C.RESET}")
                print()
        print()

    # Summary counts
    counts: dict[str, int] = {}
    for c in ciphers:
        counts[c.security] = counts.get(c.security, 0) + 1

    print(f"{C.BOLD}{'─'*70}{C.RESET}")
    print(f"{C.BOLD}  Summary  ({len(ciphers)} ciphers){C.RESET}\n")
    for label, sym in [("recommended","✔"), ("secure","✔"), ("weak","⚠"), ("insecure","✘"), ("unknown","?")]:
        if label in counts:
            sym_colour = (
                C.GREEN  if label in ("recommended", "secure") else
                C.YELLOW if label == "weak" else
                C.RED    if label == "insecure" else
                C.GREY
            )
            print(f"  {sym_colour}{sym}{C.RESET}  {label.capitalize():<14} {counts[label]}")
    print(f"{C.BOLD}{'─'*70}{C.RESET}\n")


def save_json(ciphers: list[CipherResult], target: str, outfile: str):
    data = {
        "target":    target,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "ciphers": [
            {
                "name":        c.name,
                "tls_version": c.tls_version,
                "bits":        c.bits,
                "security":    c.security,
                "kex":         c.kex_info,
            }
            for c in ciphers
        ]
    }
    with open(outfile, "w") as f:
        json.dump(data, f, indent=2)
    print(f"{C.GREEN}[+]{C.RESET} JSON report saved → {outfile}")


# ──────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────
def main():
    banner()

    parser = argparse.ArgumentParser(
        description="Run sslscan (--iana-names), parse ciphers, check ciphersuite.info security rating."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("target", nargs="?", help="Target hostname or IP")
    group.add_argument("--file", metavar="FILE",
                       help="Parse an existing sslscan XML file (must have been run with --iana-names)")
    parser.add_argument("--port",   type=int, default=443, help="Port (default: 443)")
    parser.add_argument("--output", metavar="FILE",        help="Save results as JSON")
    args = parser.parse_args()

    # ── Acquire scan data ──────────────────────
    if args.file:
        print(f"{C.BLUE}[*]{C.RESET} Reading sslscan XML from: {args.file}")
        with open(args.file) as f:
            xml_data = f.read()
        target_label = args.file
    else:
        xml_data     = run_sslscan(args.target, args.port)
        target_label = f"{args.target}:{args.port}"

    # ── Parse ciphers ──────────────────────────
    ciphers = parse_sslscan_xml(xml_data)
    if not ciphers:
        print(f"{C.YELLOW}[!]{C.RESET} XML parse returned no ciphers, trying text fallback …")
        ciphers = parse_sslscan_text(xml_data)
    if not ciphers:
        print(f"{C.RED}[!]{C.RESET} No ciphers found. Check your sslscan output.")
        sys.exit(1)

    print(f"{C.GREEN}[+]{C.RESET} Found {len(ciphers)} unique cipher(s). Querying ciphersuite.info …\n")

    # ── API lookups ────────────────────────────
    session = requests.Session()
    session.headers.update({"User-Agent": "ssl-cipher-audit/1.1"})

    for i, cipher in enumerate(ciphers, 1):
        sys.stdout.write(f"\r  {C.GREY}[{i}/{len(ciphers)}]{C.RESET} {cipher.name:<55}")
        sys.stdout.flush()
        query_ciphersuite_info(cipher, session)
        time.sleep(RATE_LIMIT)
        if cipher.security in ("weak", "insecure"):
            fetch_cipher_alerts(cipher, session)
            time.sleep(RATE_LIMIT)

    sys.stdout.write("\r" + " " * 70 + "\r")

    # ── Display & save ─────────────────────────
    print_results(ciphers, target_label)

    if args.output:
        save_json(ciphers, target_label, args.output)

    # Non-zero exit if any cipher is weak or worse (useful in CI/pipelines)
    worst = max(ciphers, key=lambda c: SECURITY_ORDER.get(c.security, 4))
    sys.exit(SECURITY_ORDER.get(worst.security, 0))


if __name__ == "__main__":
    main()
