"""Build the two data-only Shadowrocket sets on test-ads. Python 3.11+."""
import argparse
import datetime as dt
import hashlib
import ipaddress
import re
import sys
import time
import urllib.request
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONFIG = HERE.parent / 'test-vpn_rules.conf'
URL = 'https://raw.githubusercontent.com/Alesnyt/vpn_rules/test-ads/'
FEEDS = {
    'adguard': 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',
}
# The primary sources are dedicated ad-server sections.
SECTIONS = {
    'AdGuard common Cyrillic filters ad servers': 'ru',
    'AdGuard common Cyrillic filters ad servers first-party': 'ru',
    'AdGuard Russian filter ad servers first-party': 'ru',
    'AdGuard Base filter ad servers': 'global',
    'AdGuard Base filter ad servers first-party': 'global',
    'AdGuard Base filter ad servers foreign': 'global',
    'AdGuard Mobile Ads filter ad servers': 'global',
}
# Additional sources are mixed-use. Accept only individually reviewed roots in
# their named sections, never all trackers or all EasyList entries.
AD_MEASUREMENT = {
    'AdGuard Tracking Protection filter third-party trackers': {'weborama-tech.ru': 'ru'},
    'EasyList ad servers': {'adlooxtracking.com': 'global'},
}
RT = {'a.rutube.ru', 'ssp.rutube.ru'}
# A preexisting static REJECT in the pilot is never generated again.
# New feeds must not expand to unrelated .ai names or shared service roots.
KEEP = set("""
ai local localhost invalid test example home.arpa internal onion alexclubs.com
rutube.ru rtbcdn.ru rutubelist.ru rutube.video rutubecdn.ru
github.com githubusercontent.com githubassets.com github.io jsdelivr.net
google.com gstatic.com googleapis.com googleusercontent.com googletagmanager.com
firebaseio.com firebaseapp.com appspot.com recaptcha.net cloudflare.com
youtube.com youtube-nocookie.com googlevideo.com ytimg.com gvt1.com
instagram.com cdninstagram.com fbcdn.net whatsapp.com whatsapp.net
telegram.org telegram.me telegram-cdn.org t.me telegra.ph
apple.com apple-dns.net cdn-apple.com icloud.com icloud-content.com
yandex.ru yandex.com yandex.net yandex.kz yandex.cloud yandexcloud.net
yastatic.net yadi.sk ya.ru vk.com vk.ru vk.me userapi.com vkuseraudio.net
vk-cdn.net vkuser.net vk.team mail.ru my.com ok.ru okcdn.ru imgsmail.ru
sber.ru sberbank.ru gosuslugi.ru nalog.ru tinkoff.ru tbank.ru vtb.ru
wildberries.ru wb.ru ozon.ru ozon.com avito.ru megafon.ru mts.ru
aviasales.ru aviasales.com trueconf.ru trueconf.com obsidian.md
pushwoosh.com sharemefiles.ru mirtesen.ru testdomain12345xyz.com cdn.gallery
cdnvideo.ru startup-mobile.ap.yandex-net.ru login.ru rustore.ru
dns.google quad9.net tiktok.com githubcopilot.com fastly.net digitaloceanspaces.com
branch.io app.link onelink.me adjust.com appsflyer.com appsflyersdk.com
doubleverify.com captcha.com hcaptcha.com cloudfront.net azureedge.net
akamaized.net akamai.net amazonaws.com windows.net b-cdn.net cloudflare.net
""".split())
# Block decisions use only strict full DNS names. No regex, URL, path, option,
# exception, wildcard, IP, policy, hosted script or comment from a feed is copied.
HOST = re.compile(r'(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})')
RULE = re.compile(r'\|\|([a-z0-9.-]+)\^')
ALLOW = re.compile(r'@@\|\|([a-z0-9.-]+)(?:\^|\$|/|\||$)')
MULTI = set('com net org edu gov mil ac co ne or go gouv biz info pro app id eu comr'.split())
LIMITS = {'ru': (1200, 2400), 'global': (6500, 12000)}
# Additional manual rules on main postdate the frozen pilot config.
# Never shadow a production decision by a parent or duplicate a manual block.
MAIN_REJECT = {'bs.serving-sys.ru', 'ds.serving-sys.ru', 'ads.gpm-ssp.ru',
               'yast.rutube.ru', 'goya.rutube.ru', 'adlooxtracking.ru'}
MAX_BYTES = 512000
HEADER = '# AdGuard DNS filter, curated ad-server sections for Shadowrocket\n# GPL-3.0. Sources and changes in ads/README.md, license in ads/COPYING.\n'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def valid(host):
    if not HOST.fullmatch(host):
        return False
    a = host.split('.')
    if len(a) == 2 and a[0] in MULTI and len(a[-1]) == 2:
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return True
    return False


def parents(host):
    parts = host.split('.')
    return ['.'.join(parts[i:]) for i in range(len(parts))]


def download(name):
    url = FEEDS[name]
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Shadowrocket-ad-lists/1'})
            with urllib.request.urlopen(req, timeout=25) as r:
                require(r.status == 200 and r.url == url, name + ' unexpected response')
                data = r.read(12000001)
            require(900000 < len(data) <= 12000000, name + ' truncated or too large')
            text = data.decode('utf-8-sig')
            check_feed(name, text)
            return text
        except (OSError, ValueError) as exc:
            if attempt == 2:
                raise
            print(name, 'retry after', type(exc).__name__, file=sys.stderr)
            time.sleep(2 ** (attempt + 1))


def check_feed(name, text, now=None):
    head = text.splitlines()[:18]
    require(name == 'adguard' and '! Title: AdGuard DNS filter' in head, 'adguard title')
    stamp = next((x[17:].strip() for x in head if x.startswith('! Last modified: ')), '')
    modified = dt.datetime.fromisoformat(stamp.replace('Z', '+00:00'))
    age = (now or dt.datetime.now(dt.timezone.utc)) - modified
    require(-dt.timedelta(hours=12) <= age <= dt.timedelta(days=7), name + ' stale or future feed')
    require(50000 < text.count('\n||') < 450000, name + ' unexpected size')


def parse(text, grouped):
    rows = defaultdict(set)
    exceptions = set()
    section = ''
    for line in text.splitlines():
        if line.startswith('! Source name: '):
            section = line[15:]
            continue
        m = ALLOW.match(line)
        if m:
            exceptions.add(m[1])
            continue
        if grouped and section not in SECTIONS and section not in AD_MEASUREMENT:
            continue
        m = RULE.fullmatch(line)
        if m and valid(m[1]):
            if grouped and section in AD_MEASUREMENT and m[1] not in AD_MEASUREMENT[section]:
                continue
            rows[section if grouped else '*'].add(m[1])
    return rows, exceptions


def read_config(conf):
    require(conf.count('[Rule]') == conf.count('[General]') == 1, 'sections')
    require('update-url = ' + URL + CONFIG.name in conf.splitlines(), 'wrong update address')
    rows = [s.split(',') for s in conf.split('[Rule]')[1].split('[Host]')[0].splitlines()
            if s and not s.startswith('#')]
    require(rows[98:100] == [['RULE-SET', URL + 'ads/' + k + '.list', 'REJECT'] for k in LIMITS],
            'test list URL or order')
    require(len(rows) == 1534 and rows[-1] == ['FINAL', 'DIRECT'], 'routing change requires review')
    require(all(r[-1] == 'REJECT' and r[0] in ('DOMAIN','DOMAIN-SUFFIX') for r in rows[:98]), 'pilot')
    return rows


def generate(conf, feeds):
    rows = read_config(conf)
    ag, allow_a = parse(feeds['adguard'], True)
    require(set(SECTIONS) <= ag.keys(), 'AdGuard source section missing')
    for section, roots in AD_MEASUREMENT.items():
        require(roots.keys() <= ag.get(section, set()), 'reviewed ad measurement source missing')
        for root, group in roots.items():
            # Use the same host, exception, collision and suffix checks as other networks.
            target = 'AdGuard common Cyrillic filters ad servers' if group == 'ru' else 'AdGuard Base filter ad servers'
            ag[target].add(root)
    return select(rows, ag, allow_a)


def select(rows, ag, allow_a):
    explicit = {r[1] for r in rows if r[0] in ('DOMAIN', 'DOMAIN-SUFFIX')}
    protected = set(KEEP) | allow_a | MAIN_REJECT
    protected.update(r[1] for r in rows if r[0] == 'DOMAIN-SUFFIX' and '.' in r[1])
    # Guard against an upstream parent domain hiding an existing rule.
    ancestors = {v for h in explicit | protected for v in parents(h)}
    static = {r[1] for r in rows[:98]}
    candidates = {}
    for section, group in SECTIONS.items():
        for host in ag[section]:
            chain = set(parents(host))
            if host in RT:
                if section != 'AdGuard Russian filter ad servers first-party':
                    continue
                require(not chain & (allow_a | static), 'RUTUBE exception')
                candidates[host] = ('ru', 'DOMAIN')
                continue
            if host in ancestors or chain & (protected | static):
                continue
            if host.split('.')[0] in ('login','auth','oauth','authv2','dns','sso','id','pay','api','captcha','payment','passport','account','accounts','push','ocsp','crl'):
                continue
            ru = group == 'ru' or host.endswith(('.ru','.su','.xn--p1ai'))
            # link.ru also covers unrelated redirect subdomains. Match its apex only.
            exact = 'first-party' in section or host.count('.') > 1 or host == 'link.ru'
            kind = 'DOMAIN' if exact else 'DOMAIN-SUFFIX'
            candidates.setdefault(host, ('ru' if ru else 'global', kind))
    require(RT <= candidates.keys(), 'RUTUBE host missing from reviewed feeds')
    for roots in AD_MEASUREMENT.values():
        for root, group in roots.items():
            require(candidates.get(root) == (group, 'DOMAIN-SUFFIX'),
                    'reviewed ad measurement conflict or exception')
    out = {k: [] for k in LIMITS}
    for host, (group, kind) in sorted(candidates.items()):
        if any(candidates.get(p, ('',''))[1] == 'DOMAIN-SUFFIX' for p in parents(host)[1:]):
            continue
        out[group].append(f'{kind},{host}')
    return {key: HEADER + '\n'.join(lines) + '\n' for key, lines in out.items()}


def validate(conf, result, previous):
    rows = read_config(conf)
    require(set(result) == set(LIMITS), 'expected two lists')
    seen = set()
    for key, (low, high) in LIMITS.items():
        data = result[key]
        require(data.startswith(HEADER), 'unexpected header')
        require(len(data.encode('utf-8')) <= MAX_BYTES, 'ad list too large')
        items = data[len(HEADER):].splitlines()
        require(low <= len(items) <= high and len(items) == len(set(items)), key + ' count')
        if previous:
            old = {l for l in previous[key].splitlines() if l and not l.startswith('#')}
            require(len(old ^ set(items)) <= max(15, len(old) // 5), key + ' changed by over 20%')
        for item in items:
            kind, h = item.split(',')
            require(kind in ('DOMAIN','DOMAIN-SUFFIX') and valid(h) and h not in seen, 'invalid or duplicate rule')
            require(not set(parents(h)) & KEEP or (key == 'ru' and h in RT and kind=='DOMAIN'), 'protected domain')
            require(not set(parents(h)) & MAIN_REJECT and not any(x.endswith('.'+h) for x in MAIN_REJECT),
                    'production ad rule collision')
            seen.add(h)
        for roots in AD_MEASUREMENT.values():
            for root, group in roots.items():
                if key == group:
                    require('DOMAIN-SUFFIX,' + root in items, 'missing reviewed ad measurement rule')
        if key == 'ru':
            require(all('DOMAIN,' + h in items for h in RT), 'missing RUTUBE rules')
    require(not seen.intersection(r[1] for r in rows if r[0] in ('DOMAIN','DOMAIN-SUFFIX')), 'existing route collision')
    require(not any(parent in seen for host in KEEP for parent in parents(host)), 'protected parent')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--offline', type=Path, help='read input files from this directory')
    ap.add_argument('--check', action='store_true', help='compare only, without writing')
    args = ap.parse_args()
    conf = CONFIG.read_text()
    feeds = {k: (args.offline / (k + '.txt')).read_text() if args.offline else download(k) for k in FEEDS}
    for k, v in feeds.items():
        check_feed(k, v)
    paths = {k: HERE / (k + '.list') for k in LIMITS}
    previous = {k: f.read_text() for k, f in paths.items() if f.exists()}
    require(not previous or previous.keys() == paths.keys(), 'partial snapshot')
    result = generate(conf, feeds)
    validate(conf, result, previous)
    for k, data in result.items():
        print(k, len(data.splitlines()) - 2, hashlib.sha256(data.encode()).hexdigest())
        if args.check:
            require(data == previous.get(k), 'generated version differs')
    if not args.check:
        for k, f in paths.items():
            if result[k] != previous.get(k):
                tmp = f.with_suffix('.tmp')
                tmp.write_text(result[k])
                tmp.replace(f)


if __name__ == '__main__':
    main()
