"""
ip_check.py v2 - IP reputation report

Checks one or more IPs for:
  - Owner: ISP / AS owner, network, usage type, domain, country
  - Reputation: AbuseIPDB confidence score, VirusTotal detections (and which vendors)
  - Reports: how many, from how many users, when (first/last), top attack categories, latest reports
  - DNS blacklists: Spamhaus ZEN, SpamCop, UCEPROTECT L1, PSBL
  - Hosting: reverse DNS (PTR) and domains seen on this IP (VirusTotal passive DNS)

Usage:
    python ip_check.py 185.220.101.1
    python ip_check.py 185.220.101.1 8.8.8.8

Setup (once):
    pip install requests dnspython
    API keys must be set as environment variables ABUSEIPDB_KEY and VT_KEY
    (setx on Windows, export on macOS/Linux). Never put keys in this file.

Limits (free tiers):
    VirusTotal: 4 requests/minute, 2 per IP here -> the script waits 30 s between IPs.
    AbuseIPDB: 1,000 checks/day.
"""

import ipaddress
import os
import sys
import time
from collections import Counter
from datetime import datetime, timezone

import dns.exception
import dns.resolver
import dns.reversename
import requests

ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY")
VT_KEY = os.environ.get("VT_KEY")
TIMEOUT = 15          # seconds per HTTP request
DNS_TIMEOUT = 5       # seconds per DNS query
MAX_AGE_DAYS = 90     # AbuseIPDB report window
VT_WAIT_SECONDS = 30  # pause between IPs to respect VirusTotal's free limit

# AbuseIPDB report category IDs -> names (https://www.abuseipdb.com/categories)
ABUSE_CATEGORIES = {
    1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders", 4: "DDoS Attack",
    5: "FTP Brute-Force", 6: "Ping of Death", 7: "Phishing", 8: "Fraud VoIP",
    9: "Open Proxy", 10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
    13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection",
    17: "Spoofing", 18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host",
    21: "Web App Attack", 22: "SSH", 23: "IoT Targeted",
}

# DNS blacklists to query (zone -> display name)
DNSBL_ZONES = {
    "zen.spamhaus.org": "Spamhaus ZEN",
    "bl.spamcop.net": "SpamCop",
    "dnsbl-1.uceprotect.net": "UCEPROTECT L1",
    "psbl.surriel.com": "PSBL",
}


class ApiError(Exception):
    pass


# ---------- helpers ----------

def parse_iso(ts):
    """'2026-11-27T20:59:43+00:00' -> aware datetime (or None)."""
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


def fmt_date(dt):
    """datetime -> '2026-11-27 20:59 UTC (1 day ago)'."""
    if dt is None:
        return "-"
    dt = dt.astimezone(timezone.utc)
    days = (datetime.now(timezone.utc) - dt).days
    ago = "today" if days == 0 else f"{days} day{'s' if days != 1 else ''} ago"
    return f"{dt:%Y-%m-%d %H:%M} UTC ({ago})"


def shorten(text, limit=80):
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


# ---------- AbuseIPDB ----------

def check_abuseipdb(ip):
    if not ABUSEIPDB_KEY:
        raise ApiError("ABUSEIPDB_KEY not set")
    resp = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": MAX_AGE_DAYS, "verbose": "true"},
        timeout=TIMEOUT,
    )
    if resp.status_code == 429:
        raise ApiError("daily limit reached")
    if resp.status_code != 200:
        raise ApiError(f"HTTP {resp.status_code}")
    d = resp.json()["data"]

    reports = d.get("reports") or []
    dates = [parse_iso(r.get("reportedAt")) for r in reports]
    dates = [x for x in dates if x]
    categories = Counter(
        ABUSE_CATEGORIES.get(c, f"Category {c}")
        for r in reports for c in (r.get("categories") or [])
    )
    latest = sorted(reports, key=lambda r: r.get("reportedAt") or "", reverse=True)[:3]

    return {
        "score": d.get("abuseConfidenceScore"),
        "total_reports": d.get("totalReports"),
        "distinct_users": d.get("numDistinctUsers"),
        "last_reported": parse_iso(d.get("lastReportedAt")),
        "first_reported": min(dates) if dates else None,
        "top_categories": categories.most_common(5),
        "fetched_count": len(reports),
        "latest_reports": latest,
        "isp": d.get("isp"),
        "usage": d.get("usageType"),
        "domain": d.get("domain"),
        "hostnames": d.get("hostnames") or [],
        "country": d.get("countryName") or d.get("countryCode"),
        "country_code": d.get("countryCode"),
        "is_tor": d.get("isTor"),
        "is_whitelisted": d.get("isWhitelisted"),
    }


# ---------- VirusTotal ----------

def vt_get(path):
    if not VT_KEY:
        raise ApiError("VT_KEY not set")
    resp = requests.get(
        f"https://www.virustotal.com/api/v3/{path}",
        headers={"x-apikey": VT_KEY},
        timeout=TIMEOUT,
    )
    if resp.status_code == 429:
        raise ApiError("rate limit hit (free tier: 4 requests/min)")
    if resp.status_code != 200:
        raise ApiError(f"HTTP {resp.status_code}")
    return resp.json()


def check_virustotal(ip):
    a = vt_get(f"ip_addresses/{ip}")["data"]["attributes"]
    stats = a.get("last_analysis_stats", {})
    flagged_by = sorted(
        engine for engine, res in (a.get("last_analysis_results") or {}).items()
        if res.get("category") in ("malicious", "suspicious")
    )
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "flagged_by": flagged_by,
        "as_owner": a.get("as_owner"),
        "asn": a.get("asn"),
        "network": a.get("network"),
        "country": a.get("country"),
    }


def check_vt_domains(ip, limit=10):
    """Domains that resolved to this IP (passive DNS), newest first."""
    data = vt_get(f"ip_addresses/{ip}/resolutions?limit={limit}").get("data", [])
    rows = []
    for item in data:
        attr = item.get("attributes", {})
        ts = attr.get("date")
        when = datetime.fromtimestamp(ts, tz=timezone.utc) if ts else None
        rows.append((attr.get("host_name"), when))
    rows.sort(key=lambda r: r[1] or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    return rows


# ---------- DNS: reverse lookup + blacklists ----------

def reverse_dns(ip):
    try:
        answer = dns.resolver.resolve(dns.reversename.from_address(ip), "PTR", lifetime=DNS_TIMEOUT)
        return [r.to_text().rstrip(".") for r in answer]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        return []


def interpret_dnsbl(zone, codes):
    if any(c.startswith("127.255.255.") for c in codes):
        return "could not check (list refused the query; your DNS resolver may be a public one)"
    if zone == "zen.spamhaus.org":
        parts = []
        for c in codes:
            last = int(c.split(".")[-1])
            if last in (2, 3, 9):
                parts.append("SBL (known spam/abuse source)")
            elif 4 <= last <= 7:
                parts.append("XBL (infected/exploited host)")
            elif last in (10, 11):
                parts.append("PBL (residential/dynamic range - policy, not proof of abuse)")
            else:
                parts.append(f"code {c}")
        return "LISTED: " + ", ".join(sorted(set(parts)))
    return "LISTED (" + ", ".join(codes) + ")"


def check_dnsbl(ip_obj):
    if ip_obj.version != 4:
        return {"(all)": "skipped - these lists support IPv4 only"}
    reversed_ip = ".".join(reversed(str(ip_obj).split(".")))
    results = {}
    for zone, name in DNSBL_ZONES.items():
        try:
            answer = dns.resolver.resolve(f"{reversed_ip}.{zone}", "A", lifetime=DNS_TIMEOUT)
            results[name] = interpret_dnsbl(zone, sorted(r.to_text() for r in answer))
        except dns.resolver.NXDOMAIN:
            results[name] = "not listed"
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            results[name] = "could not check (no answer)"
    return results


# ---------- run all checks, isolating failures ----------

def safe(fn, *args):
    try:
        return fn(*args), None
    except ApiError as e:
        return None, str(e)
    except requests.RequestException as e:
        return None, f"network error: {e.__class__.__name__}"


def print_report(ip, abuse, abuse_err, vt, vt_err, domains, domains_err, ptr, dnsbl):
    line = "=" * 64
    print(line)
    print(f"IP REPORT: {ip}")
    print(line)

    # OWNER
    print("OWNER")
    owner = (abuse or {}).get("isp") or (vt or {}).get("as_owner") or "-"
    asn = f" (AS{vt['asn']})" if vt and vt.get("asn") else ""
    print(f"  ISP / owner    : {owner}{asn}")
    if vt and vt.get("as_owner") and abuse and vt["as_owner"] != abuse.get("isp"):
        print(f"  AS owner (VT)  : {vt['as_owner']}")
    print(f"  Network        : {(vt or {}).get('network') or '-'}")
    print(f"  Usage type     : {(abuse or {}).get('usage') or '-'}")
    print(f"  Domain         : {(abuse or {}).get('domain') or '-'}")
    country = (abuse or {}).get("country") or (vt or {}).get("country") or "-"
    print(f"  Country        : {country}")
    flags = []
    if abuse and abuse.get("is_tor"):
        flags.append("TOR exit node")
    if abuse and abuse.get("is_whitelisted"):
        flags.append("whitelisted by AbuseIPDB")
    print(f"  Flags          : {', '.join(flags) if flags else '-'}")

    # REPUTATION
    print("REPUTATION")
    if abuse:
        print(f"  AbuseIPDB      : {abuse['score']}/100 confidence of abuse")
    else:
        print(f"  AbuseIPDB      : error - {abuse_err}")
    if vt:
        print(f"  VirusTotal     : {vt['malicious']} malicious, {vt['suspicious']} suspicious, "
              f"{vt['harmless']} harmless, {vt['undetected']} undetected")
        if vt["flagged_by"]:
            print(f"  Flagged by     : {', '.join(vt['flagged_by'])}")
    else:
        print(f"  VirusTotal     : error - {vt_err}")

    # REPORTS
    print(f"REPORTS (AbuseIPDB, last {MAX_AGE_DAYS} days)")
    if abuse:
        print(f"  Total          : {abuse['total_reports']} reports from {abuse['distinct_users']} users")
        print(f"  Last reported  : {fmt_date(abuse['last_reported'])}")
        print(f"  Oldest fetched : {fmt_date(abuse['first_reported'])}")
        if abuse["top_categories"]:
            cats = ", ".join(f"{name} x{n}" for name, n in abuse["top_categories"])
            print(f"  Top categories : {cats}  (from {abuse['fetched_count']} fetched reports)")
        for r in abuse["latest_reports"]:
            names = ", ".join(ABUSE_CATEGORIES.get(c, f"Category {c}") for c in (r.get("categories") or []))
            when = fmt_date(parse_iso(r.get("reportedAt")))
            print(f"  - {when} | {names or 'no category'}")
            if r.get("comment"):
                print(f"      \"{shorten(r['comment'])}\"")
    else:
        print(f"  error - {abuse_err}")

    # DNS BLACKLISTS
    print("DNS BLACKLISTS")
    for name, result in dnsbl.items():
        print(f"  {name:<15}: {result}")

    # HOSTING
    print("HOSTING")
    print(f"  Reverse DNS    : {', '.join(ptr) if ptr else '-'}")
    if abuse and abuse["hostnames"]:
        print(f"  Hostnames      : {', '.join(abuse['hostnames'])}")
    if domains_err:
        print(f"  Domains seen   : error - {domains_err}")
    elif domains:
        print("  Domains seen on this IP (VirusTotal passive DNS, newest first):")
        for host, when in domains:
            print(f"    {host:<40} {when:%Y-%m-%d}" if when else f"    {host}")
    else:
        print("  Domains seen   : none recorded")
    print()


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    targets = []
    for raw in sys.argv[1:]:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            print(f"Skipping '{raw}': not a valid IP")
            continue
        if not ip.is_global:
            print(f"Skipping {ip}: private/reserved address, no external lookup needed")
            continue
        targets.append(ip)

    for i, ip in enumerate(targets):
        if i > 0:
            print(f"Waiting {VT_WAIT_SECONDS}s (VirusTotal free-tier limit)...\n")
            time.sleep(VT_WAIT_SECONDS)
        ip_str = str(ip)
        abuse, abuse_err = safe(check_abuseipdb, ip_str)
        vt, vt_err = safe(check_virustotal, ip_str)
        domains, domains_err = safe(check_vt_domains, ip_str)
        print_report(ip_str, abuse, abuse_err, vt, vt_err, domains, domains_err,
                     reverse_dns(ip_str), check_dnsbl(ip))


if __name__ == "__main__":
    main()
