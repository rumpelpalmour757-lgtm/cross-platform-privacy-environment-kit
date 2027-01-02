"""The repository's routing goes into the person's own program and comes out again, and nothing else changes."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import build_routing
import proxy_routing as rules
import v2rayn_setup

GROUP = '🚀 节点选择'
PROFILE = f'''
proxies:
  - {{name: "A, 1", type: socks5, server: 127.0.0.1, port: 1}}
proxy-groups:
  - {{name: 国内, type: select, proxies: [DIRECT, "{GROUP}"]}}
  - {{name: 其他, type: select, proxies: ["{GROUP}", DIRECT]}}
  - {{name: "{GROUP}", type: select, proxies: ["A, 1", DIRECT]}}
  - {{name: "a,b", type: select, proxies: ["A, 1"]}}
rules:
  - DOMAIN-SUFFIX,example.org,DIRECT
  - MATCH,其他
'''
VERGE = '''# Profiles Config for Clash Verge
current: Rabc
items:
- {uid: Merge, type: merge, file: Merge.yaml}
- {uid: r1, type: rules, file: r1.yaml}
- {uid: Rabc, type: remote, name: no, file: Rabc.yaml, url: "https://example.org/private", option: {rules: r1}}
'''
PARTY = '''items:
  - {id: 19400e75, name: one, type: remote, url: "https://example.org/private", override: [mine]}
  - {id: other, name: two, type: remote, override: []}
current: 19400e75
'''


class Base(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.place = Path(folder.name), Path(folder.name) / 'kept'

    def row(self, key, folder, running=False):
        return {'id': key, 'name': key, 'running': running, 'folder': folder, 'can': 'put'}

    def write(self, files):
        for name, text in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, 'utf-8')


class RuleTests(Base):
    def test_only_the_placeholder_changes(self):
        ours = [line[4:] for line in build_routing.build_clash_yaml().splitlines() if line.startswith('  - ')]
        self.assertEqual([r.replace(GROUP, 'PROXY') for r in rules.clash_rules(GROUP)], ours)

    def test_the_first_offer_is_where_unmatched_traffic_ends(self):
        self.write({'p.yaml': PROFILE})
        self.assertEqual(rules.groups(rules._read(self.root / 'p.yaml')), [GROUP, '其他'])
        for odd in (None, [], {'proxy-groups': 3}, {'proxy-groups': [{'name': 5}], 'rules': [7]}):
            self.assertEqual(rules.groups(odd), [])

    def test_yaml_is_read_as_the_programs_read_it(self):
        self.write({'a.yaml': 'a: no\nb: 19400e75x\nc: true\nd: 012\ne: "1e5"\nf: 12:30\n'})
        self.assertEqual(rules._read(self.root / 'a.yaml'), {'a': 'no', 'b': '19400e75x', 'c': True, 'd': 12, 'e': '1e5', 'f': '12:30'})


class ClashTests(Base):
    def test_verge_gets_them_first_and_gives_them_back(self):
        mine = 'prepend: ["DOMAIN,mine.example,DIRECT"]\nappend: []\ndelete: [x]\n'
        self.write({'profiles.yaml': VERGE, 'profiles/r1.yaml': mine, 'profiles/Rabc.yaml': PROFILE, 'clash-verge.yaml': 'rules: []'})
        row, extra = self.row('verge', self.root), self.root / 'profiles/r1.yaml'
        before = {p: p.read_bytes() for p in self.root.rglob('*') if p.is_file() and p != extra}
        self.assertEqual(rules.state(row)['groups'][0], GROUP)
        for _ in range(2):  # Twice is the same as once.
            rules.change(row, GROUP, self.place)
            self.assertEqual(rules._read(extra), {'prepend': [*rules.clash_rules(GROUP), 'DOMAIN,mine.example,DIRECT'], 'append': [], 'delete': ['x']})
        state = rules.state(row)
        self.assertEqual((state['ours'], state['on']), (True, False))  # The running rules are still the old ones.
        (self.root / 'clash-verge.yaml').write_text(json.dumps({'rules': rules.clash_rules(GROUP)}, ensure_ascii=False), 'utf-8')
        self.assertTrue(rules.state(row)['on'])
        (self.root / 'clash-verge.yaml').write_bytes(before[self.root / 'clash-verge.yaml'])
        rules.change(row, None, self.place)
        self.assertEqual(rules._read(extra)['prepend'], ['DOMAIN,mine.example,DIRECT'])
        self.assertEqual({p: p.read_bytes() for p in before}, before)
        for group in (None, '没有这个组', '国内'):
            with self.assertRaises(rules.Refused):
                rules.change(row, group, self.place)

    def test_a_strange_file_name_is_never_followed(self):
        self.write({'profiles.yaml': VERGE.replace('file: r1.yaml', 'file: ../../r1.yaml'), 'profiles/Rabc.yaml': PROFILE})
        self.assertIn('没有改动', rules.state(self.row('verge', self.root))['why'])

    def test_party_ties_them_to_the_subscription_in_use(self):
        self.write({'profile.yaml': PARTY.replace('id: 19400e75', 'id: "19400e75"').replace('current: 19400e75', 'current: "19400e75"'),
                    'override.yaml': 'items: [{id: mine, name: m, type: local, ext: yaml, global: false, updated: 1}]', 'profiles/19400e75.yaml': PROFILE})
        row = self.row('party', self.root)
        first = rules._read(self.root / 'profile.yaml'), rules._read(self.root / 'override.yaml')
        with self.assertRaisesRegex(rules.Refused, '退出'):
            rules.change({**row, 'running': True}, GROUP, self.place)
        rules.change(row, GROUP, self.place)
        index = rules._read(self.root / 'profile.yaml')
        self.assertEqual([r['override'] for r in index['items']], [['mine', rules.PARTY_ID], []])
        self.assertEqual(index['current'], '19400e75')
        self.assertEqual(rules._read(self.root / f'override/{rules.PARTY_ID}.yaml'), {'+rules': rules.clash_rules(GROUP)})
        rules.change(row, None, self.place)
        self.assertEqual((rules._read(self.root / 'profile.yaml'), rules._read(self.root / 'override.yaml')), first)
        self.assertFalse((self.root / f'override/{rules.PARTY_ID}.yaml').exists())


class V2rayNTests(Base):
    def database(self, columns='RuleVersion INTEGER, FinalOutboundTag TEXT, '):
        with closing(sqlite3.connect(self.root / 'guiNDB.db')) as db, db:
            db.execute(f'CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT, Url TEXT, RuleSet TEXT, RuleNum INTEGER, '
                       f'Enabled INTEGER, {columns}Sort INTEGER, IsActive INTEGER)')
            db.executemany('INSERT INTO RoutingItem (Id, Remarks, RuleSet, Sort, IsActive) VALUES (?, ?, ?, ?, ?)',
                           [('1', 'own', '[]', 1, 0), ('2', 'second', '[]', 2, 1)])

    def rows(self):
        with closing(sqlite3.connect(self.root / 'guiNDB.db')) as db:
            return db.execute('SELECT Remarks, IsActive FROM RoutingItem ORDER BY Sort').fetchall()

    def test_one_more_set_and_back_to_the_one_before(self):
        for columns in ('RuleVersion INTEGER, FinalOutboundTag TEXT, ', ''):
            with self.subTest(columns=columns):
                (self.root / 'guiNDB.db').unlink(missing_ok=True)
                self.database(columns)
                row = self.row('v2rayn', self.root)
                self.assertEqual(rules.state(row), {'on': False, 'ours': False})
                for _ in range(2):
                    rules.change(row, 'yes', self.place)
                    self.assertEqual(self.rows(), [('own', 0), ('second', 0), (rules.NAME, 1)])
                self.assertEqual(rules.state(row), {'on': True, 'ours': True})
                with closing(sqlite3.connect(self.root / 'guiNDB.db')) as db:
                    stored = json.loads(db.execute('SELECT RuleSet FROM RoutingItem WHERE IsActive = 1').fetchone()[0])
                want = json.loads(Path(rules.__file__).with_name('routing-claude-ecosystem.json').read_text('utf-8'))
                self.assertEqual([{k[0].lower() + k[1:]: v for k, v in r.items() if k != 'Id'} for r in stored], want)
                rules.change(row, None, self.place)
                self.assertEqual(self.rows(), [('own', 0), ('second', 1)])
                with self.assertRaises(rules.Refused):
                    rules.change(row, None, self.place)

    def test_v2rayn_moving_the_last_rule_into_its_own_field_is_still_ours(self):
        self.database()
        rules.change(self.row('v2rayn', self.root), 'yes', self.place)
        with closing(sqlite3.connect(self.root / 'guiNDB.db')) as db, db:
            stored = json.loads(db.execute('SELECT RuleSet FROM RoutingItem WHERE IsActive = 1').fetchone()[0])
            db.execute("UPDATE RoutingItem SET RuleSet = ?, FinalOutboundTag = 'proxy' WHERE IsActive = 1", [json.dumps(stored[:-1])])
        self.assertTrue(rules.state(self.row('v2rayn', self.root))['on'])

    def test_an_old_or_missing_database_is_left_alone(self):
        self.assertIn('打开它一次', rules.state(self.row('v2rayn', self.root))['why'])
        with closing(sqlite3.connect(self.root / 'guiNDB.db')) as db, db:
            db.execute('CREATE TABLE RoutingItem (Id TEXT, Remarks TEXT)')
        self.assertIn('太旧', rules.state(self.row('v2rayn', self.root))['why'])


class InstallTests(Base):
    LINK = 'https://example.org/sub?key=private'

    def install(self, deploy, link=LINK):
        with patch.dict('os.environ', LOCALAPPDATA=str(self.root)), patch.object(v2rayn_setup, '_listening', return_value=False), \
                patch.object(v2rayn_setup, 'download', lambda target: target.write_bytes(b'')), \
                patch.object(v2rayn_setup, 'unpack', lambda archive, folder: folder.mkdir()), patch.object(v2rayn_setup, 'deploy', deploy):
            return v2rayn_setup.install(link, self.place, lambda: True)

    def test_an_error_removes_everything_this_run_added(self):
        def broken(program, link, place, works):
            place.mkdir()
            raise OSError('x')
        with self.assertRaises(OSError):
            self.install(broken)
        self.assertEqual([p for p in self.root.rglob('*') if p.name != 'Programs'], [])

    def test_an_existing_folder_is_never_touched(self):
        (self.root / 'Programs/v2rayN').mkdir(parents=True)
        with self.assertRaises(rules.Refused):
            self.install(None)
        self.assertTrue((self.root / 'Programs/v2rayN').exists())

    def test_links(self):
        self.assertEqual(v2rayn_setup.checked_link(f' {self.LINK}\n'), self.LINK)
        self.assertEqual(v2rayn_setup.checked_link(''), '')
        for bad in ('vmess://private', 'private.org', 'https:///private', 'https://a private', 'https://[private', 'file:///c:/private'):
            with self.assertRaises(rules.Refused) as caught:
                v2rayn_setup.checked_link(bad)
            self.assertNotIn('private', str(caught.exception))

    def test_an_archive_cannot_write_elsewhere(self):
        import zipfile
        for name in ('../x', 'top/../../x', 'other/x', 'top/c:x', 'top\\..\\x'):
            with zipfile.ZipFile(self.root / 'a.zip', 'w') as package:
                package.writestr('top/v2rayN.exe', b'')
                package.writestr(name, b'')
            with self.assertRaises(OSError):
                v2rayn_setup.unpack(self.root / 'a.zip', self.root / 'out/app')


if __name__ == '__main__':
    unittest.main()
