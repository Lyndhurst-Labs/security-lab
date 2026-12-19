"""Fast unit tests: no VM, no network. Run with `make test`."""
import gzip
import io
import json
import lzma
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from labvm import build, cli, core, verify, vm
from labvm.console import TermFilter

CFG = {'cpus': 2, 'memory_mib': 2048, 'disk_gib': 8}


class LabTestCase(unittest.TestCase):
    """Points all state at a private temporary .lab directory."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='labunit-'))
        self.patch = mock.patch.object(core, 'LAB', self.tmp / '.lab')
        self.patch.start()
        self.lock = core.load_lock()

    def tearDown(self):
        self.patch.stop()
        shutil.rmtree(self.tmp)

    def make_instance(self, name='lab'):
        d = core.instance_dir(name)
        d.mkdir(mode=0o700)
        return d


class ArgvTests(LabTestCase):
    def test_render_is_minimal_and_exact(self):
        d = self.make_instance()
        argv = vm.render_argv('lab', CFG, self.lock)
        self.assertEqual(argv[1:], [
            '--cpus', '2', '--memory', '2048', '--bootloader', f'efi,variable-store={d}/efi.vars',
            '--device', f'virtio-blk,path={d}/disk.raw', '--device', 'virtio-serial,pty',
            '--device', 'virtio-rng'])
        self.assertTrue(argv[0].endswith('/downloads/vfkit-v0.6.4'))
        self.assertEqual(verify.argv_problems(argv, 'lab')[2], [])

    def test_allowlist_rejects_every_extra_device_and_option(self):
        self.make_instance()
        base = vm.render_argv('lab', CFG, self.lock)
        for extra in (['--device', 'virtio-net,nat'], ['--device', 'virtio-net,unixSocketPath=/x.sock'],
                      ['--device', 'virtio-fs,sharedDir=/Users,mountTag=h'],
                      ['--device', 'virtio-vsock,port=2,socketURL=/s'],
                      ['--device', 'virtio-blk,path=/tmp/extra.raw'], ['--device', 'rosetta,mountTag=r'],
                      ['--device', 'virtio-balloon'], ['--device', 'virtio-gpu'], ['--device', 'nbd,uri=nbd://h/x'],
                      ['--restful-uri', 'tcp://localhost:8081'], ['--timesync', 'vsockPort=1'], ['--gui'],
                      ['--cloud-init', '/x/user-data'], ['--ignition', '/x'], ['--cpus', '8']):
            with self.subTest(extra=extra):
                self.assertTrue(verify.argv_problems(base + extra, 'lab')[2])
        missing = [a for a in base if a != 'virtio-rng'][:-1]
        self.assertTrue(verify.argv_problems(missing, 'lab')[2])
        other = base[:]
        other[other.index('virtio-serial,pty')] = 'virtio-serial,stdio'
        self.assertTrue(verify.argv_problems(other, 'lab')[2])


class ConfigTests(LabTestCase):
    def write(self, data):
        p = self.tmp / 'lab.json'
        p.write_text(data if isinstance(data, str) else json.dumps(data))
        return p

    def test_valid(self):
        self.assertEqual(core.load_config(self.write(CFG)), CFG)

    def test_rejections(self):
        bad = [dict(CFG, extra=1), {'cpus': 2, 'memory_mib': 2048}, dict(CFG, cpus=0), dict(CFG, cpus=4096),
               dict(CFG, memory_mib=512), dict(CFG, memory_mib=10 ** 9), dict(CFG, disk_gib=2),
               dict(CFG, disk_gib=5000), dict(CFG, cpus=True), dict(CFG, cpus='2'), dict(CFG, cpus=2.0), [CFG]]
        for data in bad + ['{not json', '']:
            with self.subTest(data=data), self.assertRaises(core.LabError):
                core.load_config(self.write(data))


def docker_deb(lock):
    return next(d for d in lock['debs'] if d['repo'] == 'docker')


class LockTests(LabTestCase):
    def test_repo_lock_is_valid_and_complete(self):
        self.assertTrue(self.lock['debs'])
        self.assertEqual(self.lock['vfkit']['team_id'], 'HYSCB8KRL2')
        # every pinned Docker package has exactly its pinned version among the .deb files, and nothing else
        files = sorted(d['path'].rsplit('/', 1)[1] for d in self.lock['debs'] if d['repo'] == 'docker')
        want = sorted(f"{n}_{v.split(':', 1)[-1]}_arm64.deb" for n, v in self.lock['docker']['packages'].items())
        self.assertEqual(files, want)
        self.assertFalse([d for d in self.lock['debs'] if 'docker.io' in d['path'] or 'containerd_' in d['path']])

    def test_tampered_locks_rejected(self):
        good = json.loads(core.LOCKFILE.read_text())
        edits = [lambda l: l['vfkit'].update(url='http://example.invalid/vfkit'),
                 lambda l: l['vfkit'].update(sha256='abc'),
                 lambda l: l['vfkit'].update(team_id='bad'),
                 lambda l: l['image'].update(sha512='0' * 64),
                 lambda l: l['repos'][0].update(inrelease_sha256='Z' * 64),
                 lambda l: l['debs'][0].update(path='pool/../../etc/passwd.deb'),
                 lambda l: l['debs'][0].update(repo='elsewhere'),
                 lambda l: l['debs'][0].update(size='1'),
                 lambda l: l.update(packages=['docker.io; rm -rf /']),
                 lambda l: l.pop('docker'),
                 lambda l: l.update(docker=[]),
                 lambda l: l['repos'][0].update(name='docker'),
                 lambda l: l['docker'].update(url='http://download.docker.com/linux/debian'),
                 lambda l: l['docker'].update(url="https://download.docker.com/linux/debian'; reboot; '"),
                 lambda l: l['docker'].update(url='https://download.docker.com/linux/../debian'),
                 lambda l: l['docker'].update(url='https://download.docker.com/linux/debian?x=1'),
                 lambda l: l['docker'].update(key_url='http://download.docker.com/linux/debian/gpg'),
                 lambda l: l['docker'].update(key_url=None),
                 lambda l: l['docker'].update(key_sha256='0' * 63),
                 lambda l: l['docker'].update(key_sha256='A' * 64),
                 lambda l: l['docker'].update(key_fingerprint='9dc858229fc7dd38854ae2d88d81803c0ebfcd88'),
                 lambda l: l['docker'].update(key_fingerprint=int('9' * 40)),
                 lambda l: l['docker'].update(suite="trixie'"),
                 lambda l: l['docker'].update(suite='../x'),
                 lambda l: l['docker'].update(component='stable test'),
                 lambda l: l['docker'].update(component=''),
                 lambda l: l['docker'].update(packages={}),
                 lambda l: l['docker'].update(packages=['docker-ce']),
                 lambda l: l['docker']['packages'].update({"docker-ce'": '1.0'}),
                 lambda l: l['docker']['packages'].update({'docker-ce': "5:29.0'; reboot; '"}),
                 lambda l: l['docker']['packages'].update({'docker-ce': '29.0 x'}),
                 lambda l: l['docker']['packages'].update({'docker-ce': '$(reboot)'}),
                 lambda l: l['docker']['packages'].update({'docker-ce': 29}),
                 lambda l: docker_deb(l).update(path='dists/trixie/pool/stable/arm64/../../../x_arm64.deb'),
                 lambda l: docker_deb(l).update(path="dists/trixie/pool/stable/arm64/x'y_arm64.deb"),
                 lambda l: docker_deb(l).update(path='dists/trixie/pool/stable/arm64/sub/x_arm64.deb'),
                 lambda l: docker_deb(l).update(path='dists/forky/pool/stable/arm64/x_arm64.deb'),
                 lambda l: docker_deb(l).update(path='dists/trixie/pool/test/arm64/x_arm64.deb'),
                 lambda l: docker_deb(l).update(path='pool/main/d/docker-ce/x_arm64.deb'),
                 lambda l: l['debs'][-1].update(path='dists/trixie/pool/stable/arm64/x_arm64.deb'),
                 lambda l: docker_deb(l).update(sha256=None),
                 lambda l: docker_deb(l).update(path=None),
                 lambda l: docker_deb(l).update(repo=['docker'])]
        for edit in edits:
            lock = json.loads(json.dumps(good))
            edit(lock)
            p = self.tmp / 'lock.json'
            p.write_text(json.dumps(lock))
            with self.subTest(edit=edit), self.assertRaises(core.LabError):
                core.load_lock(p)


DOCKER_INDEX = '''Package: docker-ce
Version: 5:29.0.0-1~debian.13~trixie
Depends: containerd.io (>= 2.1.5)
Filename: dists/trixie/pool/stable/arm64/docker-ce_29.0.0-1~debian.13~trixie_arm64.deb
Size: 1000
SHA256: {a}
Description: engine
 continuation line: not a field

Package: containerd.io
Version: 2.4.3-1~debian.13~trixie
Filename: dists/trixie/pool/stable/arm64/containerd.io_2.4.3-1~debian.13~trixie_arm64.deb
Size: 2000
SHA256: {b}

Package: docker-ce-rootless-extras
Version: 5:29.0.0-1~debian.13~trixie
Filename: dists/trixie/pool/stable/arm64/docker-ce-rootless-extras_29.0.0-1~debian.13~trixie_arm64.deb
Size: 3000
SHA256: {c}
'''.format(a='a' * 64, b='b' * 64, c='c' * 64)
DEBIAN_INDEX = '''Package: busybox-static
Version: 1:1.37.0-6+b9
Filename: pool/main/b/busybox/busybox-static_1.37.0-6+b9_arm64.deb
Size: 847552
SHA256: {d}
'''.format(d='d' * 64)
URI = "LAB-URI 'file:/var/lib/lab-repo/{}' {} 1 MD5Sum:00\r\n"
CONSOLE = (URI.format('docker/dists/trixie/pool/stable/arm64/containerd.io_2.4.3-1%7edebian.13%7etrixie_arm64.deb', 'c')
           + URI.format('docker/dists/trixie/pool/stable/arm64/docker-ce_29.0.0-1%7Edebian.13%7Etrixie_arm64.deb', 'd')
           + URI.format('debian/pool/main/b/busybox/busybox-static_1.37.0-6%2bb9_arm64.deb', 'b'))


class DockerRepoTests(LabTestCase):
    """Docker's own apt repository: pinned .deb files at build time, signed live index at pin time."""

    def setUp(self):
        super().setUp()
        self.idx = self.tmp / 'idx'
        self.idx.mkdir()
        (self.idx / 'Packages').write_text(DOCKER_INDEX)
        with lzma.open(self.idx / 'Packages.xz', 'wt') as f:
            f.write(DEBIAN_INDEX)
        self.files = [(None, self.idx / 'Packages.xz', None, 'debian/dists/trixie/main/binary-arm64/Packages.xz'),
                      (None, self.idx / 'Packages', None, 'docker/dists/trixie/stable/binary-arm64/Packages')]
        self.synthetic = json.loads(json.dumps(self.lock))
        self.synthetic['docker']['packages'] = {'docker-ce': '5:29.0.0-1~debian.13~trixie',
                                                'containerd.io': '2.4.3-1~debian.13~trixie'}

    def test_build_media_is_pinned_debs_only(self):
        files = build.repo_files(self.lock)
        docker = [f for f in files if f[3].startswith('docker/')]
        self.assertEqual(len(docker), len(self.lock['docker']['packages']))
        for url, local, digest, rel in docker:
            self.assertRegex(url, r'^https://download\.docker\.com/linux/debian/dists/trixie/pool/stable/arm64/'
                                  r'[^/]+_arm64\.deb$')
            self.assertEqual(url.split('/linux/debian/', 1)[1], rel.split('/', 1)[1])
            self.assertEqual(local, core.LAB / 'downloads' / 'repo' / rel)
        for url, _, digest, rel in files:      # build time uses only files pinned in the lock
            self.assertRegex(digest, '^[0-9a-f]{64}$', url)
            self.assertFalse(rel.startswith('docker/') and not rel.endswith('.deb'), rel)   # no Docker index

    def test_resolve_media_has_pinned_key_and_no_debs(self):
        files = build.repo_files(self.lock, with_debs=False)
        self.assertFalse([f for f in files if f[3].endswith('.deb')])
        (key,) = [f for f in files if f[3].startswith('docker/')]
        self.assertEqual(key, ('https://download.docker.com/linux/debian/gpg', core.LAB / 'downloads' / 'repo' /
                               'docker/docker.asc', self.lock['docker']['key_sha256'], 'docker/docker.asc'))
        self.assertEqual(build.docker_index(self.lock), [
            ('https://download.docker.com/linux/debian/dists/trixie/InRelease', 'docker/dists/trixie/InRelease'),
            ('https://download.docker.com/linux/debian/dists/trixie/stable/binary-arm64/Packages',
             'docker/dists/trixie/stable/binary-arm64/Packages')])

    def test_build_env(self):
        env = build.build_env('provision', 'n0nce', self.lock)
        debs = ' '.join(f"docker/{d['path']}" for d in self.lock['debs'] if d['repo'] == 'docker')
        pkgs = ' '.join(f'{n}={v}' for n, v in sorted(self.lock['docker']['packages'].items()))
        want = {'MODE': 'provision', 'NONCE': 'n0nce', 'PACKAGES': 'iptables busybox-static',
                'REPOS': 'debian:trixie debian-security:trixie-security', 'DOCKER_REPO': 'docker trixie stable',
                'DOCKER_KEY': 'docker/docker.asc', 'DOCKER_PACKAGES': pkgs, 'DOCKER_DEBS': debs}
        self.assertEqual(env, ''.join(f"{k}='{v}'\n" for k, v in want.items()))
        self.assertIn('docker-ce=5:', pkgs)
        # what sh actually sees when provision.sh sources it
        (self.tmp / 'build.env').write_text(env)
        out = subprocess.run(['/bin/sh', '-c', '. "$1"; printf "%s\\n" "$MODE" "$NONCE" "$PACKAGES" "$REPOS" '
                              '"$DOCKER_REPO" "$DOCKER_KEY" "$DOCKER_PACKAGES" "$DOCKER_DEBS"', 'sh',
                              str(self.tmp / 'build.env')], capture_output=True, text=True, env={})
        self.assertEqual(out.stdout.split('\n')[:-1], list(want.values()))

    def test_build_env_refuses_quotes_even_past_load_lock(self):
        for edit in (lambda l: l.update(packages=["x'; reboot; '"]),
                     lambda l: l['docker']['packages'].update({'docker-ce': "1'\nMODE=x"}),
                     lambda l: docker_deb(l).update(path='dists/x/$(reboot).deb')):
            lock = json.loads(json.dumps(self.lock))
            edit(lock)
            with self.subTest(edit=edit), self.assertRaises(core.LabError):
                build.build_env('provision', 'n', lock)

    def test_packages_index_formats(self):
        with gzip.open(self.idx / 'Packages.gz', 'wt') as f:
            f.write(DOCKER_INDEX)
        plain, gz = build.packages_index(self.idx / 'Packages'), build.packages_index(self.idx / 'Packages.gz')
        self.assertEqual(plain, gz)
        st = plain['dists/trixie/pool/stable/arm64/docker-ce_29.0.0-1~debian.13~trixie_arm64.deb']
        self.assertEqual((st['Package'], st['Version'], st['SHA256'], st['Size']),
                         ('docker-ce', '5:29.0.0-1~debian.13~trixie', 'a' * 64, '1000'))
        self.assertEqual(len(plain), 3)
        self.assertEqual(list(build.packages_index(self.idx / 'Packages.xz')),
                         ['pool/main/b/busybox/busybox-static_1.37.0-6+b9_arm64.deb'])

    def test_pin_debs_parses_docker_uris(self):
        debs = build.pin_debs(CONSOLE, self.files, self.synthetic)
        self.assertEqual(debs, [
            {'repo': 'docker', 'path': 'dists/trixie/pool/stable/arm64/containerd.io_2.4.3-1~debian.13~trixie_arm64.deb',
             'sha256': 'b' * 64, 'size': 2000},
            {'repo': 'docker', 'path': 'dists/trixie/pool/stable/arm64/docker-ce_29.0.0-1~debian.13~trixie_arm64.deb',
             'sha256': 'a' * 64, 'size': 1000},
            {'repo': 'debian', 'path': 'pool/main/b/busybox/busybox-static_1.37.0-6+b9_arm64.deb',
             'sha256': 'd' * 64, 'size': 847552}])
        lock = dict(self.synthetic, debs=debs)
        p = self.tmp / 'lock.json'
        p.write_text(json.dumps(lock))
        self.assertEqual(core.load_lock(p)['debs'], debs)

    def test_pin_debs_refusals(self):
        extra = URI.format('docker/dists/trixie/pool/stable/arm64/docker-ce-rootless-extras_29.0.0-1%7edebian.13'
                           '%7etrixie_arm64.deb', 'x')
        missing = URI.format('docker/dists/trixie/pool/stable/arm64/docker-ce_9.9.9_arm64.deb', 'x')
        other = json.loads(json.dumps(self.synthetic))
        other['docker']['packages']['docker-ce'] = '5:29.0.1-1~debian.13~trixie'
        cases = {'unpinned Docker package': (CONSOLE + extra, self.synthetic),
                 'pinned package not resolved': (CONSOLE.split('\n', 1)[1], self.synthetic),
                 'different version': (CONSOLE, other),
                 'not in the index': (CONSOLE + missing, self.synthetic),
                 'no URIs': ('nothing\n', self.synthetic)}
        for label, (console, lock) in cases.items():
            with self.subTest(label), self.assertRaises(core.LabError):
                build.pin_debs(console, self.files, lock)


class FilterTests(unittest.TestCase):
    def feed_split(self, data):
        """Output must not depend on how the input is chunked."""
        whole = TermFilter().feed(data)
        for cut in range(len(data) + 1):
            f = TermFilter()
            self.assertEqual(f.feed(data[:cut]) + f.feed(data[cut:]), whole, cut)
        f = TermFilter()
        self.assertEqual(b''.join(f.feed(bytes([b])) for b in data), whole)
        return whole

    def test_plain_text_and_safe_csi_pass(self):
        s = b'hello\r\n\x1b[1;31mred\x1b[0m \x1b[2J\x1b[H\x1b[?25l\x1b[?1049h\x1b(0q\x1b(B\tok \xc3\xa9\xe2\x98\x83'
        self.assertEqual(self.feed_split(s), s)

    def test_strings_dropped(self):
        for s in (b'\x1b]52;c;ZXZpbA==\x07', b'\x1b]52;c;ZXZpbA==\x1b\\', b'\x1b]0;title\x07',
                  b'\x1bP$q m\x1b\\', b'\x1bP+q544e\x1b\\', b'\x1b_apc\x1b\\', b'\x1b^pm\x1b\\', b'\x1bXsos\x1b\\'):
            with self.subTest(s=s):
                self.assertEqual(self.feed_split(b'a' + s + b'b'), b'ab')

    def test_reply_eliciting_sequences_dropped(self):
        for s in (b'\x1b[6n', b'\x1b[5n', b'\x1b[c', b'\x1b[0c', b'\x1b[>c', b'\x1b[=c', b'\x1b[x', b'\x1b[18t',
                  b'\x1b[?2026$p', b'\x1b[2$p', b'\x1b[>0q', b'\x1b[?u', b'\x1b[>1u', b'\x1bZ', b'\x05',
                  b'\x1b[?1000h', b'\x1b[?1003h', b'\x1b[?1004h', b'\x1b[?1006h', b'\x1b[20h', b'\x1b[5i',
                  b'\x1b[1 q', b'\x1b[?2004;1000h', b'\x1b[?25$p', b'\x1b[1;1;1;1;1T', b'\x1b[3b'):
            with self.subTest(s=s):
                self.assertEqual(self.feed_split(b'a' + s + b'b'), b'ab')

    def test_c1_controls_dropped(self):
        for s in (b'\x9b6n', b'\x9d52;c;eA==\x07', b'\xc2\x9b6n', b'\xc2\x9d', b'\xc2\x90', b'\xe0\x82\x9b',
                  b'\xc0\x9b', b'\xed\xa0\x80', b'\x80', b'\xff'):
            with self.subTest(s=s):
                out = self.feed_split(b'a' + s + b'b')
                self.assertNotIn(b'\x9b', out)
                self.assertNotIn(b'\x9d', out)
                self.assertNotIn(b'\x1b', out)
                self.assertTrue(out.startswith(b'a') and out.endswith(b'b'))

    def test_unterminated_and_oversized(self):
        f = TermFilter()
        self.assertEqual(f.feed(b'x\x1b]52;c;'), b'x')
        self.assertEqual(f.feed(b'A' * 5000), b'')          # still inside the dropped string
        self.assertEqual(f.feed(b'\x07after'), b'after')
        f = TermFilter()
        self.assertEqual(f.feed(b'\x1b]0;t\x1b[31mred'), b'\x1b[31mred')   # ESC ends the string
        f = TermFilter()
        self.assertEqual(f.feed(b'\x1b[' + b'1;' * 100 + b'm' + b'ok'), b'ok')
        f = TermFilter()
        out = f.feed(b'\x1b]' + b'z' * (1 << 17) + b'tail')     # never swallow output forever;
        self.assertEqual(out, b'z' * ((1 << 17) - (1 << 16) - 1) + b'tail')   # leftovers are plain text
        f = TermFilter()
        self.assertEqual(f.feed(b'\x1b[12\x1b]52;c;x\x07ok'), b'ok')        # aborted CSI, then OSC

    def test_endless_csi_does_not_grow_memory(self):
        f = TermFilter()
        for _ in range(100):
            self.assertEqual(f.feed(b'\x1b[' + b'1' * 100000 if _ == 0 else b'1' * 100000), b'')
        self.assertLessEqual(len(f.seq), 64)
        self.assertEqual(f.feed(b'mok'), b'ok')

    def test_cut_mid_utf8_and_mid_sequence(self):
        f = TermFilter()
        self.assertEqual(f.feed(b'\xe2\x98'), b'')
        self.assertEqual(f.feed(b'\x83!'), b'\xe2\x98\x83!')
        self.assertEqual(f.feed(b'\x1b'), b'')
        self.assertEqual(f.feed(b']52;'), b'')
        self.assertEqual(f.feed(b'c;x\x1b'), b'')
        self.assertEqual(f.feed(b'\\done'), b'done')


class PathTests(LabTestCase):
    def test_bad_names(self):
        for n in ('', 'Lab', '1lab', '../x', 'a/b', 'a' * 32, 'lab ', '-x', 'lab\n', '.lab', None, 'x;rm'):
            with self.subTest(n=n), self.assertRaises(core.LabError):
                core.instance_dir(n)
        self.assertTrue(str(core.instance_dir('a' * 31)).endswith('a' * 31))

    def test_symlinked_instance_refused_and_target_untouched(self):
        victim = self.tmp / 'victim'
        victim.mkdir()
        (victim / 'keep.txt').write_text('keep')
        os.symlink(victim, core.state_dir('instances') / 'evil')
        for fn in (cli.cmd_destroy, cli.cmd_stop, cli.cmd_reset):
            with self.subTest(fn=fn.__name__), self.assertRaises(core.LabError):
                fn('evil')
        self.assertEqual((victim / 'keep.txt').read_text(), 'keep')

    def test_symlinked_state_dirs_refused(self):
        core.state_dir()
        other = self.tmp / 'other'
        other.mkdir()
        os.symlink(other, core.LAB / 'instances')
        with self.assertRaises(core.LabError):
            core.instance_dir('lab')

    def test_symlinked_files_refused(self):
        d = self.make_instance()
        target = self.tmp / 'target'
        target.write_text('x')
        os.symlink(target, d / 'vm.json')
        with self.assertRaises(core.LabError):
            vm.stop('lab')
        self.assertTrue(target.exists())

    def test_clean_refuses_with_instances(self):
        self.make_instance('keepme')
        with self.assertRaises(core.LabError):
            cli.cmd_clean()
        self.assertTrue(core.instance_dir('keepme').is_dir())


class ForgedPidTests(LabTestCase):
    def test_forged_pid_file_never_kills_innocent_process(self):
        d = self.make_instance()
        innocent = subprocess.Popen(['/bin/sleep', '60'])
        try:
            time.sleep(0.2)
            ident = core.identity(innocent.pid)
            self.assertIsNotNone(ident)
            vf = str(vm.vfkit_path(self.lock))
            rec = dict(pid=innocent.pid, start=ident['start'], pty='/dev/ttys001')
            forged = [
                dict(rec, exe=ident['exe'], argv=ident['argv']),                     # the sleep itself
                dict(rec, exe=vf, argv=vm.render_argv('lab', CFG, self.lock)),       # claims to be our vfkit
                dict(rec, exe=vf, argv=ident['argv'], start='0.0'),
                {'pid': innocent.pid},
                {'pid': str(innocent.pid)},
                {'pid': 1, 'exe': '/sbin/launchd', 'argv': ['/sbin/launchd'], 'start': '0', 'pty': 'x'},
                [innocent.pid]]
            for rec in forged:
                with self.subTest(rec=rec):
                    (d / 'vm.json').write_text(json.dumps(rec))
                    self.assertIsNone(vm.running('lab'))
                    vm.stop('lab', timeout=1)
                    self.assertIsNone(innocent.poll(), 'innocent process was signalled')
        finally:
            innocent.kill()
            innocent.wait()


class BaselineTests(LabTestCase):
    def setUp(self):
        super().setUp()
        b = core.state_dir('baseline')
        with open(b / 'disk.raw', 'wb') as f:
            f.write(b'\0' * 512 + b'EFI PART' + os.urandom(1000))
            f.truncate(8 << 20)
        (b / 'efi.vars').write_bytes(os.urandom(4096))
        self.lock_bytes = b'synthetic lock'
        meta = {'inputs': build.baseline_inputs(self.lock_bytes, CFG['disk_gib']),
                'disk.raw': core.sparse_digest(b / 'disk.raw'), 'efi.vars': core.sparse_digest(b / 'efi.vars')}
        core.write_json(b / 'meta.json', meta)
        self.b = b

    def test_untampered_accepted(self):
        self.assertTrue(build.check_baseline(CFG, self.lock_bytes))

    def test_tamper_refused(self):
        p = self.b / 'disk.raw'
        with open(p, 'r+b') as f:
            f.seek(4 << 20)
            f.write(b'x')
        with self.assertRaises(core.LabError):
            build.check_baseline(CFG, self.lock_bytes)

    def test_resize_and_changed_inputs_refused(self):
        os.truncate(self.b / 'disk.raw', 9 << 20)
        with self.assertRaises(core.LabError):
            build.check_baseline(CFG, self.lock_bytes)
        with self.assertRaises(core.LabError):
            build.check_baseline(CFG, b'different lock')
        with self.assertRaises(core.LabError):
            build.check_baseline(dict(CFG, disk_gib=9), self.lock_bytes)

    def test_efi_tamper_refused(self):
        (self.b / 'efi.vars').write_bytes(b'\0' * 4096)
        with self.assertRaises(core.LabError):
            build.check_baseline(CFG, self.lock_bytes)

    def test_package_media_is_readable_by_apt_sandbox(self):
        src = self.tmp / 'x.deb'
        src.write_bytes(b'deb')
        os.chmod(src, 0o600)
        build.media_tar(self.tmp / 'm.tar', [(None, src, None, 'debian/pool/x.deb')])
        with tarfile.open(self.tmp / 'm.tar') as t:
            (m,) = t.getmembers()
        self.assertEqual((m.name, m.mode, m.uid, m.gid), ('debian/pool/x.deb', 0o644, 0, 0))

    def test_sparse_digest_matches_clone(self):
        vm.clone(self.b / 'disk.raw', self.tmp / 'clone.raw')
        self.assertEqual(core.sparse_digest(self.tmp / 'clone.raw'), core.sparse_digest(self.b / 'disk.raw'))


GOOD_FACTS = {
    'virtio': ['0x0002 virtio_blk', '0x0003 virtio_console', '0x0004 virtio_rng'],
    'pci': ['0x1af4 0x1042 0x010000', '0x1af4 0x1043 0x078000', '0x1af4 0x1044 0x00ff00', '0x106b 0x1a05 0x060000'],
    'netdev': ['docker0 0', 'lo 0'], 'defroute4': ['0'], 'defroute6': ['0'],
    'routeget': ['192.0.2.1 RTNETLINK answers: Network is unreachable',
                 '169.254.169.254 RTNETLINK answers: Network is unreachable',
                 '2001:db8::1 RTNETLINK answers: Network is unreachable'],
    'mount': ['ext4 /', 'proc /proc', 'overlay /var/lib/docker/x'], 'block': ['vda 16777216'],
    'vport': ['vport2p0'], 'envhit': [], 'envscan': ['80'], 'cpus_online': ['0-1'], 'memtotal_kb': ['2000000'],
    'dockerd': ['active'], 'ss_ok': ['1'], 'tcplisten': [], 'dockerrun': ['n0nce'], 'end': ['1']}
GOOD_FACTS.update({f'{k}_n': [str(len(GOOD_FACTS[k]))] for k in verify.LISTS})   # each scan completed


class VerifyTests(LabTestCase):
    def evaluate(self, **changes):
        facts = dict(GOOD_FACTS, **changes)
        return {r.id: r.status for r in verify.guest_checks(facts, CFG, 'n0nce')}

    def test_good_facts_pass(self):
        self.assertEqual(set(self.evaluate().values()), {'PASS'})

    def test_violations_fail(self):
        cases = {'G-VIRTIO': {'virtio': GOOD_FACTS['virtio'] + ['0x0001 virtio_net']},
                 'G-NETDEV': {'netdev': ['lo 0', 'enp0s1 1']},
                 'G-ROUTES': {'defroute4': ['1']},
                 'G-MOUNTS': {'mount': ['ext4 /', 'virtiofs /mnt']},
                 'G-BLOCK': {'block': ['vda 16777216', 'vdb 2048']},
                 'G-VSOCK': {'virtio': GOOD_FACTS['virtio'] + ['0x0013 vmw_vsock_virtio_transport']},
                 'G-PORTS': {'vport': ['vport0p0 -', 'vport0p1 org.example'], 'vport_n': ['2']},
                 'G-CREDS': {'envhit': ['123 SSH_AUTH_SOCK']},
                 'G-CPU': {'cpus_online': ['0-7']}, 'G-MEM': {'memtotal_kb': ['9000000']},
                 'G-DOCKERD': {'tcplisten': ['LISTEN 0 4096 *:2375 *:* users:(("dockerd",pid=1,fd=3))']},
                 'G-DOCKER-RUN': {'dockerrun': ['stale']}}
        for cid, change in list(cases.items()) + [('G-CPU', {'cpus_online': ['0']})]:
            with self.subTest(cid=cid, change=change):
                self.assertEqual(self.evaluate(**change)[cid], 'FAIL')

    def test_missing_observations_are_not_run_never_pass(self):
        for key in ('virtio', 'netdev', 'mount', 'block', 'envscan', 'dockerrun', 'routeget', 'ss_ok'):
            with self.subTest(key=key):
                self.assertIn('NOT RUN', self.evaluate(**{key: []}).values())
        self.assertEqual(set(r.status for r in verify.guest_checks({}, CFG, 'n')), {'NOT RUN'})

    def test_exit_codes(self):
        self.make_instance()
        out = io.StringIO()
        with redirect_stdout(out):
            code, results = verify.verify('lab')     # not running: everything NOT RUN
        self.assertEqual(code, 2)
        self.assertEqual({r.status for r in results}, {'NOT RUN'})
        self.assertIn('ISOLATION NOT VERIFIED', out.getvalue())
        host_ok = [verify.Result(c, 'PASS', 'x', 'host') for c in verify.HOST]
        rec = {'pty': '/dev/ttys999'}
        cfg = mock.patch.object(verify, 'load_config', return_value=CFG)
        cfg.start()
        self.addCleanup(cfg.stop)
        for facts, want in ((GOOD_FACTS, 0), (dict(GOOD_FACTS, netdev=['eth0 1']), 1),
                            (dict(GOOD_FACTS, block=[]), 2)):
            with mock.patch.object(verify, 'running', return_value=rec), \
                    mock.patch.object(verify, 'host_checks', return_value=host_ok), \
                    mock.patch.object(verify, 'probe', return_value=(facts, 'n0nce')), \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(verify.verify('lab')[0], want)
        with mock.patch.object(verify, 'running', return_value=rec), \
                mock.patch.object(verify, 'host_checks', return_value=host_ok), \
                mock.patch.object(verify, 'probe', return_value=(None, 'console busy')), \
                redirect_stdout(io.StringIO()):
            code, results = verify.verify('lab')
        self.assertEqual(code, 2)

    def test_untrusted_evidence_is_escaped(self):
        r = verify.Result('G-X', 'FAIL', 'evil\x1b]52;c;eA==\x07\x9b', 'guest')
        self.assertNotIn('\x1b', r.line())
        self.assertNotIn('\x9b', r.line())

    def test_facts_parsing_ignores_noise(self):
        f = verify.parse_facts('junk\nF virtio 0x0002 virtio_blk\n F fake 1\nF fake 1\nF end 1\n')
        self.assertEqual((dict(f), f.malformed), ({'virtio': ['0x0002 virtio_blk'], 'end': ['1']}, frozenset()))
        f = verify.parse_facts('F virtio 0x0002 virtio_blk\nF virtio 0x01 bogus\nF envscan many\nF cpus_online 0-1\n')
        self.assertEqual((dict(f), f.malformed), ({'virtio': ['0x0002 virtio_blk'], 'cpus_online': ['0-1']},
                                                  {'virtio', 'envscan'}))
        statuses = {r.id: r.status for r in verify.guest_checks(f, CFG, 'n')}
        self.assertEqual((statuses['G-VIRTIO'], statuses['G-CREDS'], statuses['G-CPU']), ('NOT RUN', 'NOT RUN', 'PASS'))


if __name__ == '__main__':
    unittest.main()
