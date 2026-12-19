#!/usr/bin/env python3
"""Read-only fetch/converter. Emits generated file contents as JSON to stdout.

The caller saves the emitted artifacts. No app settings or servers are modified.
Rebuild offline: python3 build_profile.py --offline .
Refresh inputs: python3 build_profile.py --refresh
"""
import argparse
import base64
import concurrent.futures
import datetime as dt
import hashlib
from functools import lru_cache
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time

REPO = "Alesnyt/vpn_rules"
NAME = "AlexClubs Selective v1"
DOMAIN_TYPES = {"DOMAIN": "full:", "DOMAIN-SUFFIX": "domain:", "DOMAIN-KEYWORD": "keyword:"}
# Existing Happ resolver endpoints must remain reachable outside the VPN.
DNS_BOOTSTRAP = {"dns.google": "8.8.8.8", "dns10.quad9.net": "9.9.9.10"}
LIVESYNC_HOST = "ru.alexclubs.com"
RIPESTAT_RETRY_DELAYS = (0, 1, 2)


def get(url):
    return subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                           "--connect-timeout", "8", "--max-time", "35", url],
                          check=True, capture_output=True, text=True).stdout


def retryable_asn_error(error):
    if error.returncode in (5, 6, 7, 18, 28, 52, 55, 56, 92):
        return True
    return error.returncode == 22 and bool(re.search(
        r"returned error:\s*(408|429|500|502|503|504)\b", error.stderr or ""
    ))


def get_ripestat(url):
    for attempt, delay in enumerate(RIPESTAT_RETRY_DELAYS, start=1):
        if delay:
            time.sleep(delay)
        try:
            return get(url)
        except subprocess.CalledProcessError as error:
            if attempt == len(RIPESTAT_RETRY_DELAYS) or not retryable_asn_error(error):
                raise


AD_BASE = f"https://raw.githubusercontent.com/{REPO}/test-ads/ads/"
AD_LIMITS = {"ru": (1200, 2400), "global": (6500, 12000)}
AD_DOMAIN = re.compile(r"(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})")
RUTUBE_ADS = {"a.rutube.ru", "ssp.rutube.ru"}
PROTECTED = {*DNS_BOOTSTRAP, "alexclubs.com", "github.com", "githubusercontent.com",
             "telegram.org", "t.me", "telegram.me", "telegra.ph", "telegram-cdn.org",
             "cdn-telegram.org", "telegram.dog", "telegram.space", "tdesktop.com",
             "telegramdownload.com", "telesco.pe", "tg.dev", "tx.me", "usercontent.dev",
             "instagram.com", "cdninstagram.com", "fbcdn.net", "fbcdn.com", "fbsbx.com",
             "ig.me", "igcdn.com", "igsonar.com", "igtv.com", "instagr.am",
             "apple.com", "vk.com", "youtube.com", "google.com",
             "yandex.ru", "rutube.ru", "rtbcdn.ru", "ai"}


@lru_cache(maxsize=8)
def read_ad_list(revision, name):
    # Accept data only. Never execute build code from the filter branch.
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or name not in AD_LIMITS:
        raise ValueError("Unexpected ad source")
    path = f"ads/{name}.list"
    local = subprocess.run(["git", "show", f"{revision}:{path}"], cwd=Path(__file__).parent,
                           capture_output=True, text=True, timeout=12)
    if not local.returncode:
        return local.stdout
    url = f"https://raw.githubusercontent.com/{REPO}/{revision}/{path}"
    for attempt in range(3):
        try:
            return get(url)
        except subprocess.CalledProcessError:
            if attempt == 2:
                raise
            time.sleep(1 + attempt)


def ad_entries(revision, name):
    text = read_ad_list(revision, name)
    if len(text) > 512_000:
        raise ValueError("Oversized ad list")
    entries = []
    for line in text.splitlines():
        if line.startswith("#") or not line:
            continue
        kind, _, host = line.partition(",")
        if kind not in ("DOMAIN", "DOMAIN-SUFFIX") or not AD_DOMAIN.fullmatch(host):
            raise ValueError("Invalid ad list entry")
        if any(host == root or host.endswith("." + root) for root in PROTECTED):
            if name != "ru" or kind != "DOMAIN" or host not in RUTUBE_ADS:
                raise ValueError(f"Protected host in ad list: {host}")
        entries.append((kind, host))
    low, high = AD_LIMITS[name]
    if not low <= len(entries) <= high or len(set(entries)) != len(entries):
        raise ValueError(f"Invalid {name} filter size or duplicate entries")
    return entries


def parse(text):
    revisions = re.findall(r"^# Happ ad lists revision: ([0-9a-f]{40})$", text, re.M)
    lists = []
    section = ""
    rules = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            section = line.lower()
            continue
        if section != "[rule]":
            continue
        fields = [part.strip() for part in line.split(",")]
        kind = fields[0]
        if kind == "RULE-SET" or fields[2:3] == ["REJECT"]:
            if rules and rules[-1]["action"] != "REJECT":
                raise ValueError("All block rules must precede routing rules")
            if len(fields) != 3 or fields[2] != "REJECT":
                raise ValueError("Only REJECT ad lists are supported")
            if kind == "RULE-SET":
                name = next((k for k in AD_LIMITS if fields[1] == AD_BASE + k + ".list"), None)
                if not name or name in lists or len(revisions) != 1:
                    raise ValueError("Unexpected, repeated or unpinned rule set")
                lists.append(name)
                items = ad_entries(revisions[0], name)
            elif kind in ("DOMAIN", "DOMAIN-SUFFIX") and AD_DOMAIN.fullmatch(fields[1]):
                items = [(kind, fields[1])]
            else:
                raise ValueError("Only domain-based REJECT rules are supported")
            for typ, host in items:
                rules.append({"kind": typ, "value": host, "action": "REJECT", "line": number})
            continue
        if kind == "FINAL":
            if fields != ["FINAL", "DIRECT"]:
                raise ValueError("This converter requires FINAL,DIRECT")
            rules.append({"kind": kind, "value": "", "action": "DIRECT", "line": number})
            continue
        if kind not in {*DOMAIN_TYPES, "IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP"}:
            raise ValueError(f"Unsupported rule at {number}: {line}")
        if len(fields) < 3 or fields[2] not in {"DIRECT", "PROXY"}:
            raise ValueError(f"Unsupported action at {number}: {line}")
        if fields[3:] not in ([], ["no-resolve"]):
            raise ValueError(f"Unsupported options at {number}: {line}")
        rules.append({"kind": kind, "value": fields[1].lower(), "action": fields[2], "line": number})
    if (lists or revisions) and lists != list(AD_LIMITS):
        raise ValueError("Both ad lists are required in RU/global order")
    if lists:
        # A new exact exception must never appear effective while a higher
        # priority blocker silently overrides it on both clients.
        exact = {r["value"] for r in rules if r["action"] == "REJECT" and r["kind"] == "DOMAIN"}
        suffix = {r["value"] for r in rules if r["action"] == "REJECT" and r["kind"] == "DOMAIN-SUFFIX"}
        for r in rules:
            if r["kind"] == "DOMAIN" and r["action"] != "REJECT":
                host = r["value"]
                names = host.split(".")
                if host in exact or any(".".join(names[i:]) in suffix for i in range(len(names))):
                    raise ValueError(f"Exact route shadowed by an ad filter: {host}")
    if not rules or rules[-1]["kind"] != "FINAL":
        raise ValueError("Missing final DIRECT rule")
    return rules


def collapse(prefixes):
    networks = [ipaddress.ip_network(p, strict=True) for p in prefixes]
    result = []
    for version in (4, 6):
        result.extend(str(n) for n in ipaddress.collapse_addresses(n for n in networks if n.version == version))
    return result


def exclude_dns_bootstrap(prefixes):
    """Carve only existing resolver IPs out of broad ASN-derived proxy ranges."""
    exceptions = [ipaddress.ip_network(address + "/32")
                  for address in DNS_BOOTSTRAP.values()]
    result = []
    for prefix in prefixes:
        parts = [ipaddress.ip_network(prefix, strict=True)]
        for exception in exceptions:
            remaining = []
            for part in parts:
                if part.version == exception.version and exception.subnet_of(part):
                    remaining.extend(part.address_exclude(exception))
                else:
                    remaining.append(part)
            parts = remaining
        result.extend(str(part) for part in parts)
    return result


def fetch_asn(asn):
    url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
    response = json.loads(get_ripestat(url))
    if response.get("status") != "ok":
        raise ValueError(f"RIPEstat failed for AS{asn}")
    data = response["data"]
    cutoff = min(data["query_endtime"], data["latest_time"])
    current = [item["prefix"] for item in data["prefixes"]
               if any(t["starttime"] <= cutoff <= t["endtime"] for t in item["timelines"])]
    if not current:
        raise ValueError(f"No visible prefixes at {cutoff} for AS{asn}; manual review required")
    return asn, {"url": url, "observed_at": cutoff, "min_peers_seeing": 10,
                 "visible_prefix_count": len(current), "prefixes": collapse(current)}


def fetch_inputs():
    commit = json.loads(get(f"https://api.github.com/repos/{REPO}/commits/main"))
    revision = commit["sha"]
    url = f"https://raw.githubusercontent.com/{REPO}/{revision}/vpn_rules.conf"
    upstream = get(url)
    source = upstream.rstrip("\n") + "\n"
    asns = sorted({r["value"] for r in parse(source) if r["kind"] == "IP-ASN"})
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        asn_data = dict(executor.map(fetch_asn, asns))
    metadata = {"source_url": url, "source_commit": revision,
                "source_commit_date": commit["commit"]["committer"]["date"],
                "fetched_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                "sha256": hashlib.sha256(source.encode()).hexdigest(),
                "upstream_text_sha256": hashlib.sha256(upstream.encode()).hexdigest(),
                "snapshot_normalization": "LF text with exactly one terminal newline"}
    return source, asn_data, metadata


def parse_for_happ(source):
    # Shadowrocket needs a proxy exception for LiveSync. Happ keeps direct access
    # to the RU endpoint in its client profile.
    return [
        rule for rule in parse(source)
        if (rule["kind"], rule["value"], rule["action"]) != ("DOMAIN", LIVESYNC_HOST, "PROXY")
    ]


def build(source, asn_data, metadata):
    rules = parse_for_happ(source)
    last_proxy = max(i for i, r in enumerate(rules) if r["action"] == "PROXY")
    profile = {
        "Name": NAME, "GlobalProxy": "false",
        "RemoteDNSType": "DoH", "RemoteDNSDomain": "https://dns.google/dns-query", "RemoteDNSIP": "8.8.8.8",
        "DomesticDNSType": "DoH", "DomesticDNSDomain": "https://dns10.quad9.net/dns-query", "DomesticDNSIP": "9.9.9.10",
        "DnsHosts": {"dns.google": "8.8.8.8", "dns10.quad9.net": "9.9.9.10"},
        "DirectSites": [], "DirectIp": [], "ProxySites": [], "ProxyIp": [],
        "BlockSites": [], "BlockIp": [], "DomainStrategy": "AsIs", "FakeDNS": "false",
        "Geoipurl": "", "Geositeurl": ""
    }
    omitted = []
    for index, rule in enumerate(rules):
        kind, value, action = rule["kind"], rule["value"], rule["action"]
        # A DIRECT suffix after the final PROXY rule is equivalent to the
        # DIRECT default. Omitting it also avoids changing first-match order
        # when Happ groups all Direct rules before all Proxy rules.
        if index > last_proxy:
            omitted.append(rule)
            continue
        key = {"DIRECT": "Direct", "PROXY": "Proxy", "REJECT": "Block"}[action]
        if kind in DOMAIN_TYPES:
            profile[key + "Sites"].append(DOMAIN_TYPES[kind] + value)
        elif kind in {"IP-CIDR", "IP-CIDR6"}:
            profile[key + "Ip"].append(str(ipaddress.ip_network(value, strict=True)))
        elif kind == "IP-ASN":
            prefixes = asn_data[value]["prefixes"]
            if action == "PROXY":
                prefixes = exclude_dns_bootstrap(prefixes)
            profile[key + "Ip"].extend(prefixes)
        else:
            raise ValueError(f"Rule requires manual ordering review: {rule}")
    # These are operational exceptions, not additional destinations sent via
    # the VPN. Runtime precedence against Happ's own DNS rules needs a device test.
    if profile["BlockSites"]:
        profile["RouteOrder"] = "block-direct-proxy"
        if len(profile["BlockSites"]) != len(set(profile["BlockSites"])):
            raise ValueError("Duplicate block rules")
    profile["DirectSites"].extend("full:" + host for host in DNS_BOOTSTRAP)
    profile["DirectSites"].append("full:" + LIVESYNC_HOST)
    profile["DirectIp"].extend(address + "/32" for address in DNS_BOOTSTRAP.values())
    for key in ("DirectSites", "ProxySites"):
        profile[key] = list(dict.fromkeys(profile[key]))
    for key in ("DirectIp", "ProxyIp"):
        profile[key] = collapse(profile[key])
    for a in profile["DirectIp"]:
        for b in profile["ProxyIp"]:
            aa, bb = ipaddress.ip_network(a), ipaddress.ip_network(b)
            if aa.version == bb.version and aa.overlaps(bb):
                raise ValueError(f"Ambiguous Direct/Proxy IP overlap: {a} / {b}")
    compact = json.dumps(profile, ensure_ascii=False, separators=(",", ":"))
    payload = base64.b64encode(compact.encode()).decode()
    report = {
        **metadata,
        "profile_name": NAME,
        "source_rule_count": len(rules),
        "counts": {k: len(profile[k]) for k in ("DirectSites", "DirectIp", "ProxySites", "ProxyIp")},
        "omitted_direct_tail": omitted,
        "asn_snapshot": {a: {k: v for k, v in d.items() if k != "prefixes"} for a, d in asn_data.items()},
        "important_differences": [
            "GitHub version is authoritative for this build: Apple is PROXY, unlike the older local copy.",
            "Shadowrocket system DNS is replaced by explicit Google DoH and Quad9 non-filtering DoH. Device test required.",
            "AsIs avoids extra DNS queries purely for routing and approximates the source no-resolve IP rules.",
            "ASN rules are observed BGP prefix snapshots, not live ASN lookup or exact MaxMind equivalence.",
            "Trailing DIRECT and GEOIP RU are replaced by the DIRECT default. This preserves explicit earlier VPN exceptions.",
            "No geosite/geoip tags are used. Happ itself may still initialize its default geo files.",
            "No UpdateUrl, Provider ID, credentials, subscription changes or automatic publication.",
            "Import validation and device traffic tests are separate from offline conversion tests."
        ],
        "device_verified": False,
        "import_link_bytes": len(payload) + len("happ://routing/add/")
    }
    def pretty(obj):
        return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
    return {
        "reference-shadowrocket.conf": source,
        "reference-metadata.json": pretty(metadata),
        "asn-prefixes.json": pretty(asn_data),
        "AlexClubs-Selective-v1.json": pretty(profile),
        "IMPORT-HAPP.txt": "happ://routing/add/" + payload + "\n",
        "conversion-report.json": pretty(report)
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--refresh", action="store_true")
    group.add_argument("--offline", type=Path)
    args = parser.parse_args()
    if args.refresh:
        inputs = fetch_inputs()
    else:
        inputs = ((args.offline / "reference-shadowrocket.conf").read_text(),
                  json.loads((args.offline / "asn-prefixes.json").read_text()),
                  json.loads((args.offline / "reference-metadata.json").read_text()))
    print(json.dumps(build(*inputs), ensure_ascii=False))
