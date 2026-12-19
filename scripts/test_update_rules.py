#!/usr/bin/env python3
"""Offline regression tests for the generated Shadowrocket/Happ source policy."""
from pathlib import Path
import sys
import ipaddress
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from update_rules import (ANCHOR, BEGIN, END, SOURCES, add_meta_ranges, build, parse_source,
                          render, select_domains, valid_domain)

ROOT = Path(__file__).resolve().parent.parent
MANUAL = (ROOT / "vpn_rules.base.conf").read_text(encoding="utf-8")


def fixture_feeds(extra=()):
    # A realistic minimum-size feed, without any network calls.
    words = [f"blocked-{i}.unavailable.test" for i in range(120)]
    words += list(extra)
    return {name: "\n".join(words) for name, _ in SOURCES}


def decide(source, destination):
    # Domain-match only; the Happ compiler separately validates IP and ASN.
    section = ""
    for line in source.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line.lower()
            continue
        if section != "[rule]" or not line or line.startswith("#"):
            continue
        parts = line.split(",")
        if parts[0] == "FINAL":
            return parts[1]
        if len(parts) < 3 or parts[0] not in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"):
            continue
        kind, value, policy = parts[:3]
        if (kind == "DOMAIN" and destination == value or
                kind == "DOMAIN-SUFFIX" and (
                    destination == value or destination.endswith("." + value)) or
                kind == "DOMAIN-KEYWORD" and value in destination):
            return policy
    raise AssertionError("No FINAL rule")


class GeneratorTests(unittest.TestCase):
    def test_telegram_and_meta_ip_only(self):
        config = build(MANUAL, fixture_feeds())
        meta = ["57.144.0.0/14", "2a03:2880::/32"]
        generated = add_meta_ranges(config, meta)
        guard = generated.split("GEOIP,RU,DIRECT", 1)[0]
        for asn in (211157, 44907, 59930, 62014, 62041, 32934):
            self.assertEqual(guard.count(f"IP-ASN,{asn},PROXY,no-resolve"), 1)
        routes = [ipaddress.ip_network(line.split(",")[1]) for line in guard.splitlines()
                  if line.startswith("IP-CIDR") and line.endswith(",PROXY,no-resolve")]
        for net in meta + ["91.105.192.0/23", "149.154.160.0/20", "185.76.151.0/24",
                           "95.161.64.0/20", "2001:67c:4e8::/48", "2a0a:f280::/32",
                           *(f"91.108.{i}.0/22" for i in (4, 8, 12, 16, 20, 56)),
                           *(f"2001:b28:f23{i}::/48" for i in "cdf")]:
            self.assertIn(ipaddress.ip_network(net), routes)
        for addr in ("91.108.100.1", "2a0a:f281::1"):
            self.assertFalse(any(ipaddress.ip_address(addr) in n for n in routes))
        for bad in ([], meta[:1], meta + ["0.0.0.0/0"], meta + ["10.0.0.0/8"]):
            with self.assertRaises(ValueError):
                add_meta_ranges(config, bad)

    def test_valid_domains(self):
        for domain in ("website.com", "sub.website.co.uk", "xn--p1ai.example", "t2.ru"):
            self.assertTrue(valid_domain(domain))
        for domain in ("localhost", "*.example.com", "https://example.com",
                       "a..b", ".example.com", "a space.net", "example.com/path"):
            self.assertFalse(valid_domain(domain))
        self.assertEqual(parse_source(" # comment\n*.example.com\nDOMAIN:other.net\nhttps://bad.com\n"),
                         {"example.com", "other.net"})

    def test_empty_or_suspicious_feeds_fail_closed(self):
        feeds = fixture_feeds()
        feeds[SOURCES[0][0]] = "one.example\n"
        with self.assertRaisesRegex(ValueError, "Suspiciously small"):
            build(MANUAL, feeds)
        with self.assertRaisesRegex(ValueError, "Missing upstream"):
            build(MANUAL, {})

    def test_manual_direct_is_never_shadowed(self):
        additions = ("4pda.to", "t2.ru", "www.sber.ru", "gosuslugi.ru", "vk.com",
                     "yandex.com", "xn--e1afmkfd.xn--p1ai", "sub.wink.example",
                     "chatgpt.com", "dns.google", "dns10.quad9.net", "newblocked.example")
        domains = select_domains(MANUAL, fixture_feeds(additions))
        for protected in ("4pda.to", "t2.ru", "www.sber.ru", "gosuslugi.ru",
                          "vk.com", "yandex.com", "xn--e1afmkfd.xn--p1ai",
                          "sub.wink.example", "chatgpt.com", "dns.google", "dns10.quad9.net"):
            self.assertNotIn(protected, domains)
        self.assertIn("newblocked.example", domains)
        rendered = render(MANUAL, domains)
        self.assertEqual(rendered.count(BEGIN), 1)
        self.assertEqual(rendered.count(END), 1)
        self.assertEqual(rendered.splitlines().count("FINAL,DIRECT"), 1)
        self.assertLess(rendered.index(BEGIN), rendered.index(ANCHOR))

    def test_route_regression_and_default(self):
        published = build(MANUAL, fixture_feeds(["newblocked.example"]))
        expected = {
            "t2.ru": "DIRECT", "mail.ru": "DIRECT", "vk.com": "DIRECT",
            "sber.ru": "DIRECT", "yandex.com": "DIRECT",
            "www.wink.ru": "DIRECT", "ozon.kz": "DIRECT",
            "example.org": "DIRECT", "newblocked.example": "PROXY",
            "cdn.newblocked.example": "PROXY",
            "telegram.org": "PROXY", "chess.com": "PROXY", "t.me": "PROXY",
            "i.instagram.com": "PROXY", "static.cdninstagram.com": "PROXY",
            "ig.me": "PROXY", "igcdn.com": "PROXY", "igsonar.com": "PROXY",
            "igtv.com": "PROXY", "instagr.am": "PROXY", "notig.me": "DIRECT",
            "strava.com": "PROXY", "gopro.com": "PROXY",
            "openrouter.ai": "PROXY", "github.com": "PROXY",
            "amp-api.music.apple.com": "PROXY", "music.apple.com": "PROXY",
            "aod-ssl.itunes.apple.com": "PROXY", "audio-ssl.itunes.apple.com": "PROXY",
            "play.itunes.apple.com": "PROXY", "applemusic.com": "PROXY",
            "music-assets.cdn-apple.com": "PROXY", "radio-services.itunes.apple.com": "PROXY",
            "updates.cdn-apple.com": "DIRECT",
            "is1-ssl.mzstatic.com": "PROXY", "apps.apple.com": "DIRECT",
            "iosapps.itunes.apple.com": "DIRECT", "apps.mzstatic.com": "DIRECT",
            "swcdn.apple.com": "DIRECT", "mask.icloud.com": "DIRECT",
            "community.obsidian.md": "PROXY", "sync-01.obsidian.md": "PROXY",
            "raw.githubusercontent.com": "PROXY", "release-assets.githubusercontent.com": "PROXY",
            "cdn.jsdelivr.net": "PROXY", "apple-relay.cloudflare.com": "DIRECT",
            "google.ru": "PROXY",
            "meduza.io": "PROXY", "agentrouter.org": "PROXY",
            "ru.alexclubs.com": "PROXY",
        }
        for host, policy in expected.items():
            with self.subTest(host=host):
                self.assertEqual(decide(published, host), policy)
        self.assertIn("[Host]\nlocalhost = 127.0.0.1", published)
        self.assertTrue(published.endswith("\n"))

    def test_rutube_ad_hosts_and_playback(self):
        data = build(MANUAL, fixture_feeds())
        for host in ("bs.serving-sys.ru", "slot.bs.serving-sys.ru",
                     "ds.serving-sys.ru", "ads.gpm-ssp.ru", "yast.rutube.ru",
                     "goya.rutube.ru", "adlooxtracking.ru", "j.adlooxtracking.ru"):
            with self.subTest(host=host):
                self.assertEqual(decide(data, host), "REJECT")
        for host in ("serving-sys.ru", "other.serving-sys.ru", "slot.ds.serving-sys.ru",
                     "gpm-ssp.ru", "slot.ads.gpm-ssp.ru", "rutube.ru", "static.rutube.ru",
                     "pic.rtbcdn.ru", "river-1.rutube.ru", "video.rtbcdn.ru",
                     "bl.rutube.ru", "pic.rutube.ru", "river-ntv-rtk-d450.rtbcdn.ru",
                     "child.goya.rutube.ru", "child.yast.rutube.ru", "notadlooxtracking.ru"):
            with self.subTest(host=host):
                self.assertEqual(decide(data, host), "DIRECT")

    def test_ad_child_does_not_remove_proxy_parent(self):
        manual = MANUAL.replace("DOMAIN-SUFFIX,an.yandex.ru,REJECT",
                                "DOMAIN-SUFFIX,ads.videos.example,REJECT\nDOMAIN-SUFFIX,an.yandex.ru,REJECT")
        data = build(manual, fixture_feeds(["videos.example", "ads.videos.example"]))
        self.assertEqual(decide(data, "videos.example"), "PROXY")
        self.assertEqual(decide(data, "ads.videos.example"), "REJECT")
        self.assertNotIn("DOMAIN-SUFFIX,ads.videos.example,PROXY", data)
        self.assertEqual(decide(data, "ssp.hybrid.ai"), "REJECT")
        self.assertEqual(decide(data, "other.hybrid.ai"), "PROXY")

    def test_approved_domains_remain_below_ads(self):
        addition = "# Owner approved TEST\nDOMAIN,unrelated.example,DIRECT"
        manual = MANUAL.replace("[Rule]", "[Rule]\n" + addition)
        data = build(manual, fixture_feeds())
        self.assertLess(data.index("global.list,REJECT"), data.index(addition))
        self.assertLess(data.index(addition), data.index("DOMAIN-SUFFIX,boyaos.com,PROXY"))

    def test_stable_across_source_order(self):
        first = fixture_feeds(["newblocked.example"])
        second = {key: "\n".join(reversed(value.splitlines()))
                  for key, value in first.items()}
        self.assertEqual(build(MANUAL, first), build(MANUAL, second))

    def test_missing_manual_anchor_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "structure"):
            render(MANUAL.replace(ANCHOR, "WRONG"), ["blocked.test"])
        with self.assertRaisesRegex(ValueError, "one FINAL"):
            render(MANUAL.replace("FINAL,DIRECT", "FINAL,PROXY"), ["blocked.test"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
