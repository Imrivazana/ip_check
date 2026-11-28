"""
ip_check.py - Milestone 1: external IP enrichment (AbuseIPDB + VirusTotal)

Usage:
    python ip_check.py 8.8.8.8
    python ip_check.py 8.8.8.8 1.1.1.1

Setup (once):
    pip install requests
    Set your API keys as environment variables (never put keys in the code or in Git):
      Windows (PowerShell):  setx ABUSEIPDB_KEY "your_key"   and   setx VT_KEY "your_key"
      macOS/Linux:           export ABUSEIPDB_KEY="your_key"  and  export VT_KEY="your_key"
    Open a new terminal after setting them.
"""

import ipaddress
import os
import sys

import requests

ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY")
VT_KEY = os.environ.get("VT_KEY")
TIMEOUT = 15  # seconds


def check_abuseipdb(ip):
    """Return abuse confidence score and basic owner info from AbuseIPDB."""
    if not ABUSEIPDB_KEY:
        return {"error": "ABUSEIPDB_KEY not set"}
    resp = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=TIMEOUT,
    )
    if resp.status_code != 200:
        return {"error": f"HTTP {resp.status_code}"}
    d = resp.json()["data"]
    return {
        "score": d.get("abuseConfidenceScore"),
        "reports": d.get("totalReports"),
        "last_reported": d.get("lastReportedAt"),
        "isp": d.get("isp"),
        "usage": d.get("usageType"),
        "country": d.get("countryCode"),
    }


def check_virustotal(ip):
    """Return vendor detection counts and AS owner from VirusTotal."""
    if not VT_KEY:
        return {"error": "VT_KEY not set"}
    resp = requests.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": VT_KEY},
        timeout=TIMEOUT,
    )
    if resp.status_code != 200:
        return {"error": f"HTTP {resp.status_code}"}
    a = resp.json()["data"]["attributes"]
    stats = a.get("last_analysis_stats", {})
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "as_owner": a.get("as_owner"),
        "country": a.get("country"),
    }


def print_report(ip, abuse, vt):
    print("=" * 50)
    print(f"IP: {ip}")
    print("-" * 50)
    if "error" in abuse:
        print(f"AbuseIPDB : {abuse['error']}")
    else:
        print(f"AbuseIPDB : score {abuse['score']}/100, {abuse['reports']} reports, "
              f"last {abuse['last_reported']}")
        print(f"            ISP {abuse['isp']} | {abuse['usage']} | {abuse['country']}")
    if "error" in vt:
        print(f"VirusTotal: {vt['error']}")
    else:
        print(f"VirusTotal: {vt['malicious']} malicious, {vt['suspicious']} suspicious, "
              f"{vt['harmless']} harmless")
        print(f"            AS owner {vt['as_owner']} | {vt['country']}")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    for raw in sys.argv[1:]:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            print(f"Skipping '{raw}': not a valid IP")
            continue
        if ip.is_private:
            print(f"Skipping {ip}: private/internal address, no external lookup needed")
            continue
        print_report(str(ip), check_abuseipdb(str(ip)), check_virustotal(str(ip)))

    # TODO Milestone 2: add a third source (e.g. ipinfo or GreyNoise) as a new function
    # TODO Milestone 3: check a fake firewall CSV for accepted traffic + outbound in last 30 days
    # TODO Milestone 4: combine everything into a verdict (malicious / suspicious / likely benign)


if __name__ == "__main__":
    main()
