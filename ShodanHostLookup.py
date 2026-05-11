"""
Shodan IP Lookup Tool
Usage: python ShodanHostLookup.py
Requires: pip install shodan python-dotenv

Author: Aaron Dutton
License: MIT

---

Overview:
    Performs passive external reconnaissance on a public IPv4 address using the
    Shodan API. Returns open ports, service banners, product versions, SSL/TLS
    certificate details, ASN/org/geo data, and mapped CVEs without sending any
    traffic to the target.

    Maps to NIST CSF functions:
        ID.AM — Asset inventory and external footprint visibility
        ID.RA — Risk identification via CVE and banner fingerprinting

    Intended use cases:
        - Third-party vendor risk assessments (passive external view of vendor IPs)
        - Attack surface discovery for known IP ranges
        - SSL/TLS certificate expiry monitoring
        - CVE exposure identification by service/version

---

Input validation:
    - Rejects non-IPv4 input (hostnames, random strings) before hitting the API
    - Rejects private, loopback, link-local, multicast, reserved, and documentation
      ranges using Python stdlib ipaddress module (covers RFC 1918, RFC 5737, etc.)
    - Shodan only indexes publicly routable IPs; private/reserved ranges return 403

---

Output notes:
    - Vulns field: Shodan may return CVEs as either a dict {CVE: details} or a plain
      list depending on the API response; both are handled
    - SSL expiry: parsed from Shodan's raw ASN.1 format (YYYYMMDDHHMMSSz) into a
      human-readable date with days remaining; displays EXPIRED if past due
    - Exit codes: 0 = success, 1 = validation error or API error

---

API / free tier notes:
    - Requires SHODAN_API_KEY in a .env file (get key at account.shodan.io)
    - Free tier: ~100 query credits/month; high-traffic IPs (8.8.8.8, 1.1.1.1)
      are often served from Shodan cache and may not burn a credit
    - 403 Forbidden on a valid public IP typically means no Shodan data exists
      for that IP or the free tier credit limit has been reached
    - Hostname/domain lookups are not supported on the free tier (IPv4 only)

---

Safe IPs for testing:
    8.8.8.8        — Google DNS (clean, minimal exposure, usually cached)
    1.1.1.1        — Cloudflare DNS (clean, usually cached)
    45.33.32.156   — scanme.nmap.org (intentionally open, many CVEs, burns a credit)
    203.0.113.0    — RFC 5737 TEST-NET-3 (blocked pre-API, tests reserved IP handling)
"""

import shodan
import os
import re
import ipaddress
from datetime import datetime, timezone
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("SHODAN_API_KEY")
if not API_KEY:
    raise EnvironmentError("SHODAN_API_KEY not found in .env file")

api = shodan.Shodan(API_KEY)


def is_valid_ipv4(ip):
    pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if not re.match(pattern, ip):
        return False
    return all(0 <= int(octet) <= 255 for octet in ip.split('.'))


def is_routable(ip):
    """Return False if IP is in a reserved/private/documentation range."""
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or
                    addr.is_link_local or addr.is_multicast or
                    addr.is_reserved or addr.is_unspecified)
    except ValueError:
        return False


def format_vulns(vuln_data, indent="              ", per_row=5):
    """Return a formatted multi-line string of CVEs, 5 per row."""
    vuln_list = list(vuln_data.keys()) if isinstance(vuln_data, dict) else list(vuln_data)
    if not vuln_list:
        return "none detected"
    lines = [f"{len(vuln_list)} detected"]
    for i in range(0, len(vuln_list), per_row):
        lines.append(indent + ", ".join(vuln_list[i:i + per_row]))
    return "\n".join(lines)


def parse_ssl_expiry(raw):
    """Convert Shodan SSL expiry string to readable date with days remaining."""
    try:
        dt = datetime.strptime(raw, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
        days_left = (dt - datetime.now(timezone.utc)).days
        status = "EXPIRED" if days_left < 0 else f"{days_left} days remaining"
        return f"{dt.strftime('%Y-%m-%d')}  ({status})"
    except Exception:
        return raw


ip = input("Enter IP address to look up: ").strip()

if not is_valid_ipv4(ip):
    print(f"Error: '{ip}' is not a valid IPv4 address. Please enter an address like 8.8.8.8")
    exit(1)

if not is_routable(ip):
    print(f"Error: '{ip}' is a reserved/private address. Shodan only indexes public routable IPs.")
    exit(1)

try:
    host = api.host(ip)

    print(f"\n{'='*50}")
    print(f"IP:           {host['ip_str']}")
    print(f"Hostnames:    {', '.join(host.get('hostnames', [])) or 'n/a'}")
    print(f"Organization: {host.get('org', 'n/a')}")
    print(f"ISP:          {host.get('isp', 'n/a')}")
    print(f"ASN:          {host.get('asn', 'n/a')}")
    print(f"Country:      {host.get('country_name', 'n/a')}")
    print(f"City:         {host.get('city', 'n/a')}")
    print(f"Open Ports:   {host.get('ports', [])}")
    print(f"Last Updated: {host.get('last_update', 'n/a')}")
    print(f"Tags:         {host.get('tags', []) or 'none'}")
    print(f"Vulns:        {format_vulns(host.get('vulns', {}))}")
    print(f"{'='*50}\n")

    # Show per-banner details
    print("--- Service Banners ---")
    for item in host['data']:
        print(f"\nPort {item['port']}/{item.get('transport','tcp').upper()} | {item.get('_shodan', {}).get('module', 'unknown')}")
        print(f"  Product:  {item.get('product', 'n/a')} {item.get('version', '')}")
        print(f"  CPE:      {item.get('cpe', ['n/a'])}")
        if item.get('ssl'):
            ssl = item['ssl']
            cert = ssl.get('cert', {})
            subject = cert.get('subject', {})
            print(f"  SSL CN:   {subject.get('CN', 'n/a')}")
            print(f"  SSL Exp:  {parse_ssl_expiry(cert.get('expires', 'n/a'))}")
        if item.get('vulns'):
            banner_vulns = item['vulns']
            vuln_list = list(banner_vulns.keys()) if isinstance(banner_vulns, dict) else list(banner_vulns)
            print(f"  Vulns:    {len(vuln_list)} detected")
            for i in range(0, len(vuln_list), 5):
                print(f"            {', '.join(vuln_list[i:i+5])}")

except shodan.APIError as e:
    print(f"Shodan API Error: {e}")
    exit(1)
except Exception as e:
    print(f"Unexpected error: {e}")
    exit(1)