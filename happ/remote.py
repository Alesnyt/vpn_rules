#!/usr/bin/env python3
"""Build user-controlled Happ geodata from the checked-out Shadowrocket source.

Only generated artifacts in --output are written; no VPN server is accessed.
Wire format: XTLS/Xray-core common/geodata/geodat.proto (legacy-compatible).
"""
import argparse
import base64
import concurrent.futures
from datetime import datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
import sys

from build_profile import (
    build, parse, parse_for_happ, fetch_asn, retryable_asn_error, DOMAIN_TYPES, DNS_BOOTSTRAP,
)

ROOT = Path(__file__).resolve().parent.parent
BASE = "https://raw.githubusercontent.com/Alesnyt/vpn_rules/happ-data"
NAME = "AlexClubs Selective"
GROUPS = ("Direct", "Proxy")
DOMAIN_ENUM = {"keyword": 0, "domain": 2, "full": 3}
ARTIFACTS = ("geosite.dat", "geoip.dat", "profile.json", "IMPORT-HAPP.txt", "SUBSCRIPTION-HAPP.txt",
             "rules.json", "asn-prefixes.json", "manifest.json", "README.md")


def varint(value):
    if value < 0:
        raise ValueError("Negative protobuf integer")
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def blob(field, value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    return varint((field << 3) | 2) + varint(len(value)) + value


def integer(field, value):
    return varint(field << 3) + varint(value)


def encode_sites(flat):
    result = b""
    groups = (*GROUPS, "Block") if flat["BlockSites"] else GROUPS
    for group in groups:
        entry = blob(1, "ALEXCLUBS-" + group.upper())
        for item in flat[group + "Sites"]:
            kind, value = item.split(":", 1)
            entry += blob(2, integer(1, DOMAIN_ENUM[kind]) + blob(2, value))
        result += blob(1, entry)
    return result


def encode_ips(flat):
    result = b""
    for group in GROUPS:
        entry = blob(1, "ALEXCLUBS-" + group.upper())
        for item in flat[group + "Ip"]:
            network = ipaddress.ip_network(item, strict=True)
            cidr = blob(1, network.network_address.packed) + integer(2, network.prefixlen)
            entry += blob(2, cidr)
        result += blob(1, entry)
    return result


def domain_match(pattern, name):
    kind, value = pattern.split(":", 1)
    return ((kind == "full" and name == value) or
            (kind == "domain" and (name == value or name.endswith("." + value))) or
            (kind == "keyword" and value in name))


def ip_match(address, prefixes):
    return any(address.version == (net := ipaddress.ip_network(p)).version and address in net
               for p in prefixes)


def validate_mapping(source, asns, flat):
    """Refuse unsupported policy reordering instead of silently changing routing."""
    parsed = parse_for_happ(source)
    # Both clients apply the entire domain block group before any other
    # decisions. Compare typed patterns exactly, then test the remainder
    # independently so blocked samples cannot hide unrelated routing drift.
    blocked = [DOMAIN_TYPES[r["kind"]] + r["value"] for r in parsed if r["action"] == "REJECT"]
    if blocked != flat["BlockSites"] or flat.get("BlockIp"):
        raise ValueError("Block group differs from source")
    if blocked:
        if flat.get("RouteOrder") != "block-direct-proxy":
            raise ValueError("Incorrect block priority")
        for pattern in blocked:
            kind, name = pattern.split(":", 1)
            if name == "rtbcdn.ru" or name.endswith(".rtbcdn.ru"):
                raise ValueError("Blocked RUTUBE media host")
            if name.endswith(".rutube.ru") and (kind != "full" or name not in {
                    "a.rutube.ru", "ssp.rutube.ru", "goya.rutube.ru", "yast.rutube.ru"}):
                raise ValueError("Unreviewed RUTUBE host or suffix")
        for host in (*DNS_BOOTSTRAP, "ru.alexclubs.com", "alexclubs.com", "raw.githubusercontent.com",
                     "rutube.ru", "pic.rutube.ru", "bl.rutube.ru", "static.rutube.ru",
                     "child.goya.rutube.ru", "child.yast.rutube.ru", "rtbcdn.ru", "pic.rtbcdn.ru",
                     "river-ntv-rtk-d450.rtbcdn.ru", "telegram.org", "youtube.com",
                     "vk.com", "yandex.ru", "apple.com", "mail.ru", "other.hybrid.ai"):
            if any(domain_match(p, host) for p in blocked):
                raise ValueError(f"Protected host blocked: {host}")
    rules = [r for r in parsed if r["action"] != "REJECT"]
    last_proxy = max(i for i, rule in enumerate(rules) if rule["action"] == "PROXY")
    # Happ's default Direct-before-Proxy group order must preserve first-match.
    # Reject an overlapping PROXY that originally precedes its DIRECT exception.
    positions = {}
    for index, rule in enumerate(rules):
        if rule["kind"] in DOMAIN_TYPES:
            positions.setdefault((rule["action"], DOMAIN_TYPES[rule["kind"]] + rule["value"]), index)
    for direct in flat["DirectSites"]:
        dk, dv = direct.split(":", 1)
        for proxy in flat["ProxySites"]:
            pk, pv = proxy.split(":", 1)
            overlap = (domain_match(proxy, dv) or domain_match(direct, pv) or
                       (dk == "keyword" and pk == "keyword") or
                       (dk == "domain" and pk == "keyword") or
                       (dk == "keyword" and pk == "domain"))
            if overlap and positions[("PROXY", proxy)] < positions.get(("DIRECT", direct), -1):
                raise ValueError(f"Direct/Proxy domain overlap needs review: {direct} / {proxy}")
    probes = {"example.org", "sber.ru", "api.ipify.org", "gopro.ru", "yandex.ai"}
    for rule in rules:
        if rule["kind"] in DOMAIN_TYPES:
            value = rule["value"]
            probes.update((value, "cdn." + value, "unrelated-" + value,
                           value + ".unrelated.test", "cdn." + value + ".ru"))
    # Include operational DNS exceptions and intersections with broad keywords.
    for direct in flat["DirectSites"]:
        probes.add(direct.split(":", 1)[1])
        for proxy in flat["ProxySites"]:
            if direct.startswith("domain:") and proxy.startswith("keyword:"):
                probes.add(proxy.split(":", 1)[1] + "." + direct.split(":", 1)[1])
    addresses = set()
    for key in ("DirectIp", "ProxyIp"):
        for prefix in flat[key]:
            network = ipaddress.ip_network(prefix)
            if prefix in {"0.0.0.0/0", "::/0"}:
                raise ValueError("Global IP range needs manual review")
            addresses.update((network.network_address, network.broadcast_address,
                              network.network_address + network.num_addresses // 2))
    for destination in probes | addresses:
        is_ip = not isinstance(destination, str)
        expected = "DIRECT"
        for rule in rules[:last_proxy + 1]:
            kind, value = rule["kind"], rule["value"]
            match = False
            if not is_ip and kind in DOMAIN_TYPES:
                match = domain_match(DOMAIN_TYPES[kind] + value, destination)
            if is_ip and kind in {"IP-CIDR", "IP-CIDR6"}:
                match = ip_match(destination, [value])
            if is_ip and kind == "IP-ASN":
                match = ip_match(destination, asns[value]["prefixes"])
            if match:
                expected = rule["action"]
                # Preserve Happ's existing exact resolver exceptions when a new
                # broad ASN/parent-domain rule covers them. Explicit conflicting
                # resolver rules still fail; no general priority check is relaxed.
                if expected == "PROXY":
                    if (is_ip and kind == "IP-ASN" and
                            str(destination) in DNS_BOOTSTRAP.values()):
                        expected = "DIRECT"
                    elif (not is_ip and destination in DNS_BOOTSTRAP and
                          kind == "DOMAIN-SUFFIX" and value != destination):
                        expected = "DIRECT"
                break
        actual = "DIRECT"
        for group in GROUPS:
            match = (ip_match(destination, flat[group + "Ip"]) if is_ip else
                     any(domain_match(p, destination) for p in flat[group + "Sites"]))
            if match:
                actual = group.upper()
                break
        if actual != expected:
            raise ValueError(f"Policy changed for {destination}: {expected} -> {actual}")
    return {"domain_probes": len(probes), "ip_probes": len(addresses), "block_patterns": len(blocked)}


def make_bundle(source, asns, metadata):
    converted = build(source, asns, metadata)
    flat = json.loads(converted["AlexClubs-Selective-v1.json"])
    checks = validate_mapping(source, asns, flat)
    profile = {**flat, "Name": NAME,
               "Geositeurl": BASE + "/geosite.dat", "Geoipurl": BASE + "/geoip.dat"}
    for group in GROUPS:
        profile[group + "Sites"] = ["geosite:alexclubs-" + group.lower()]
        profile[group + "Ip"] = ["geoip:alexclubs-" + group.lower()]
    if flat["BlockSites"]:
        profile["BlockSites"] = ["geosite:alexclubs-block"]
    compact = json.dumps(profile, ensure_ascii=False, separators=(",", ":"))
    # The manually imported shell stays stable. Subscription delivery adds only
    # a version stamp so Happ re-fetches unchanged GeoSite/GeoIP URLs on a release.
    released = datetime.fromisoformat(metadata["source_commit_date"].replace("Z", "+00:00"))
    if released.tzinfo is None or released.timestamp() <= 0:
        raise ValueError("Subscription routing requires an absolute release date")
    version = str(int(released.timestamp()))
    subscription_profile = {**profile, "LastUpdated": version}
    subscription_compact = json.dumps(subscription_profile, ensure_ascii=False, separators=(",", ":"))
    def pretty(value):
        return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
    rules = {key: flat[key] for key in ("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites")}
    bundle = {
        "geosite.dat": encode_sites(flat), "geoip.dat": encode_ips(flat),
        "profile.json": pretty(profile), "rules.json": pretty(rules),
        "asn-prefixes.json": pretty(asns),
        "IMPORT-HAPP.txt": ("happ://routing/add/" + base64.b64encode(compact.encode()).decode() + "\n").encode(),
        "SUBSCRIPTION-HAPP.txt": ("happ://routing/add/" + base64.b64encode(subscription_compact.encode()).decode() + "\n").encode(),
        "README.md": ("# AlexClubs Selective — обновляемые списки Happ\n\n"
                      "Списки включают семь рекламных разделов AdGuard DNS filter и две проверенные записи из Tracking Protection и EasyList. Лицензия GPL-3.0. "
                      "[Источники и изменения](https://github.com/Alesnyt/vpn_rules/tree/test-ads/ads), "
                      "[лицензия](https://github.com/Alesnyt/vpn_rules/blob/test-ads/ads/COPYING).\n\n"
                      "Эта ветка содержит результаты автоматической сборки. Не редактировать вручную.\n\n"
                      "Исходник: [vpn_rules.conf](https://github.com/Alesnyt/vpn_rules/blob/main/vpn_rules.conf).\n\n"
                      "[Установка, обновления и отключение](https://github.com/Alesnyt/vpn_rules/blob/main/happ/REMOTE.md).\n\n"
                      "Первичная установка: открыть IMPORT-HAPP.txt, скопировать содержимое (не HTTPS-адрес) "
                      "и добавить маршрутизацию в Happ. Включение остаётся выбором пользователя.\n\n"
                      "Дальше обновляются geosite.dat и geoip.dat по постоянным URL. "
                      "Повторно копировать профиль при изменении доменов/IP не нужно. "
                      "Смена DNS/базовой политики профиля требует отдельного согласованного импорта.\n").encode(),
    }
    manifest = {
        **metadata, "profile_name": NAME, "checks": checks,
        "counts": {key: len(items) for key, items in rules.items()},
        "delivery": "Manual stable shell or optional subscription routing/add header with LastUpdated release version",
        "subscription_profile_version": version,
        "asn_note": "RIPEstat observed BGP prefix snapshot; refreshed on build, not live ASN matching",
        "dns_bootstrap_direct": DNS_BOOTSTRAP,
        "ads_revision": next((line.split()[-1] for line in source.splitlines()
                              if line.startswith("# Happ ad lists revision: ")), None),
        "files": {name: {"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}
                  for name, content in bundle.items()},
    }
    bundle["manifest.json"] = pretty(manifest)
    assert set(bundle) == set(ARTIFACTS)
    return bundle


def published_asn_snapshot(needed):
    # Pin the ref so both files come from the same validated publication.
    try:
        revision = subprocess.check_output(
            ["git", "rev-parse", "--verify", "refs/remotes/origin/happ-data^{commit}"],
            cwd=ROOT, text=True, stderr=subprocess.PIPE,
        ).strip()
        manifest = json.loads(subprocess.check_output(
            ["git", "show", f"{revision}:manifest.json"], cwd=ROOT, stderr=subprocess.PIPE,
        ))
        raw = subprocess.check_output(
            ["git", "show", f"{revision}:asn-prefixes.json"], cwd=ROOT, stderr=subprocess.PIPE,
        )
        expected = manifest["files"]["asn-prefixes.json"]["sha256"]
    except (subprocess.CalledProcessError, KeyError, TypeError, ValueError) as error:
        raise ValueError("Verified Happ ASN snapshot unavailable in origin/happ-data") from error
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("Published Happ ASN snapshot does not match the manifest SHA-256")
    snapshot = json.loads(raw)
    if not isinstance(snapshot, dict):
        raise ValueError("Published Happ ASN snapshot is not a mapping")
    for asn in needed:
        entry = snapshot.get(asn)
        prefixes = entry.get("prefixes") if isinstance(entry, dict) else None
        if not isinstance(prefixes, list) or not prefixes:
            raise ValueError(f"No verified prefixes for AS{asn} in the published Happ snapshot")
        for prefix in prefixes:
            if not isinstance(prefix, str):
                raise ValueError(f"Invalid verified prefix for AS{asn} in the published Happ snapshot")
            ipaddress.ip_network(prefix, strict=True)
    return revision, snapshot


def refresh_asn_prefixes(needed):
    current = {}
    unavailable = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        futures = {asn: executor.submit(fetch_asn, asn) for asn in needed}
        for asn, future in futures.items():
            try:
                _, current[asn] = future.result()
            except subprocess.CalledProcessError as error:
                if not retryable_asn_error(error):
                    raise
                unavailable.append(asn)
    if unavailable:
        revision, snapshot = published_asn_snapshot(unavailable)
        for asn in unavailable:
            current[asn] = snapshot[asn]
            print(f"RIPEstat unavailable after retries for AS{asn}; using verified "
                  f"origin/happ-data snapshot {revision[:12]}", file=sys.stderr)
    return {asn: current[asn] for asn in needed}


def read_inputs(refresh_asn=False, preview_uncommitted=False):
    source = (ROOT / "vpn_rules.conf").read_text().rstrip("\n") + "\n"
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    committed = subprocess.check_output(["git", "show", revision + ":vpn_rules.conf"], cwd=ROOT, text=True)
    if source != committed.rstrip("\n") + "\n" and not preview_uncommitted:
        raise ValueError("Commit source changes before publishing; source must be reproducibly pinned")
    commit_date = subprocess.check_output(["git", "show", "-s", "--format=%cI", revision], cwd=ROOT, text=True).strip()
    metadata = {"source_commit": revision,
                "source_url": f"https://raw.githubusercontent.com/Alesnyt/vpn_rules/{revision}/vpn_rules.conf",
                "source_commit_date": commit_date,
                "source_sha256": hashlib.sha256(source.encode()).hexdigest()}
    needed = sorted({rule["value"] for rule in parse(source) if rule["kind"] == "IP-ASN"})
    if refresh_asn:
        asns = refresh_asn_prefixes(needed)
    else:
        cached = json.loads((ROOT / "happ/asn-prefixes.json").read_text())
        asns = {asn: cached[asn] for asn in needed}
    return source, asns, metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--refresh-asn", action="store_true")
    parser.add_argument("--preview-uncommitted", action="store_true",
                        help="validate a generated candidate without weakening publication guard")
    args = parser.parse_args()
    bundle = make_bundle(*read_inputs(args.refresh_asn, args.preview_uncommitted))
    args.output.mkdir(parents=True, exist_ok=True)
    for name, content in bundle.items():
        (args.output / name).write_bytes(content)
    print(json.dumps(json.loads(bundle["manifest.json"])["counts"]))
