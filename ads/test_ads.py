"""Offline regressions for the published Shadowrocket config and both sets."""
import hashlib
import unittest
from datetime import datetime, timezone
from unittest.mock import patch
import build as b


def classify(rows):
    full, suffix, keyword = {}, {}, {}
    for i, r in enumerate(rows):
        if r[0] in ('DOMAIN','DOMAIN-SUFFIX','DOMAIN-KEYWORD'):
            table = {'DOMAIN':full, 'DOMAIN-SUFFIX':suffix, 'DOMAIN-KEYWORD':keyword}[r[0]]
            table.setdefault(r[1], (i, r[2]))
    def decide(host):
        default = (len(rows), 'DIRECT')
        return min([full.get(host,default)] +
                   [suffix.get(x,default) for x in b.parents(host)] +
                   [keyword[x] for x in keyword if x in host])[1]
    return decide


class Ads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.conf = b.CONFIG.read_text()
        cls.lists = {k: (b.HERE / (k + '.list')).read_text() for k in b.LIMITS}
        cls.rows = b.read_config(cls.conf)
        cls.old = [r for r in cls.rows if r[0] != 'RULE-SET']
        cls.new = list(cls.old[:98])
        for k in b.LIMITS:
            for line in cls.lists[k].splitlines():
                if not line.startswith('#'):
                    cls.new.append([*line.split(','), 'REJECT'])
        cls.new.extend(cls.old[98:])
        cls.decide = staticmethod(classify(cls.new))

    def test_exact_pilot_and_interfaces(self):
        old = ''.join(l for l in self.conf.splitlines(keepends=True) if not l.startswith((
            '# 0. Local ad rules,', 'update-url = ', 'RULE-SET,',
            '# Russian and Cyrillic ad servers', '# Global and mobile ad servers')))
        old = old.replace('\n\n\n# BOYA OS','\n\n# BOYA OS')
        self.assertEqual(hashlib.sha256(old.encode()).hexdigest(),
                         '88f1279fd9c9e1d0f0b7e623084478215cde30824fdd2fa8d64997f39e42b7bf')
        self.assertEqual(self.conf.count('update-url = '),1)
        self.assertEqual(self.conf.count('RULE-SET,'),2)
        self.assertEqual(sum(row[0]=='FINAL' for row in self.rows),1)
        b.validate(self.conf, self.lists, self.lists)

    def test_every_new_domain_and_preserved_rules(self):
        old = classify(self.old)
        probes = set()
        for r in self.old:
            if r[0].startswith('DOMAIN'):
                h = r[1]
                probes.update((h,'cdn.'+h,'near-'+h,h+'.example','cdn.'+h+'.ru'))
        for h in probes:
            self.assertEqual(self.decide(h),old(h),h)
        for r in self.new:
            if r[-1] == 'REJECT':
                self.assertEqual(self.decide(r[1]), 'REJECT',r[1])
                if r[0]=='DOMAIN-SUFFIX':
                    self.assertEqual(self.decide('inner.'+r[1]), 'REJECT')
        print('Unchanged domain probes:',len(probes))
        self.assertGreater(len(probes),7000)

    def test_services(self):
        for action, hosts in {
            'REJECT': 'a.rutube.ru ssp.rutube.ru an.yandex.ru mc.yandex.ru ssp.hybrid.ai dm-eu.hybrid.ai app.gravityads.ai www.googleadservices.com ads.adfox.ru',
            'DIRECT': 'rutube.ru www.rutube.ru video.rutube.ru pic.rutube.ru goya.rutube.ru yast.rutube.ru other.a.rutube.ru static.rtbcdn.ru login.rutube.ru vk.com id.vk.com mail.ru passport.yandex.ru music.yandex.ru sber.ru gosuslugi.ru cloud.vk.ru alexclubs.com',
            'PROXY': 'ru.alexclubs.com raw.githubusercontent.com github.com telegram.org t.me www.instagram.com graph.instagram.com graph.whatsapp.com youtube.com googlevideo.com accounts.google.com other.hybrid.ai redshieldvpn.com',
        }.items():
            for h in hosts.split():
                self.assertEqual(self.decide(h),action,h)

    def test_reject_broken_or_unsafe_updates(self):
        for broken in ('', '<html>error</html>', '||ad.example^\n'):
            with self.assertRaises(ValueError):
                b.check_feed('adguard', broken)
        for extra in ['DOMAIN,rutube.ru','DOMAIN,ru.alexclubs.com','DOMAIN,spoof.example,PROXY',
                      'DOMAIN,host.example/invalid','IP-CIDR,0.0.0.0/0','RULE-SET,example.com',
                      'DOMAIN,a.rutube.ru','DOMAIN,accounts.google.com','DOMAIN,1.2.3.4']:
            bad = dict(self.lists, ru=self.lists['ru']+extra+'\n')
            with self.assertRaises(ValueError):
                b.validate(self.conf,bad,self.lists)
        changed = dict(self.lists,ru='\n'.join(self.lists['ru'].splitlines()[:400])+'\n')
        with self.assertRaises(ValueError):
            b.validate(self.conf,changed,self.lists)
        removed = dict(self.lists,ru=self.lists['ru'].replace('DOMAIN,ssp.rutube.ru\n',''))
        with self.assertRaises(ValueError):
            b.validate(self.conf,removed,self.lists)

    def test_format_and_expiry(self):
        rows,exc = b.parse('||good.example^\n||bad.example^$third-party\n||host.test/url\n@@||allow.example^\n*.abc\n||*.invalid^\n||host.example^,DIRECT\n',False)
        self.assertEqual(rows['*'],{'good.example'})
        self.assertEqual(exc,{'allow.example'})
        with self.assertRaisesRegex(ValueError,'stale'):
            b.check_feed('adguard','! Title: AdGuard DNS filter\n! Last modified: 2020-01-01T00:00:00Z\n',datetime(2024,1,1,tzinfo=timezone.utc))

    def test_network_failure(self):
        with patch.object(b.urllib.request,'urlopen',side_effect=TimeoutError), patch.object(b.time,'sleep') as sleep:
            with self.assertRaises(TimeoutError):
                b.download('adguard')
            self.assertEqual(sleep.call_count,2)


if __name__ == '__main__':
    unittest.main()
