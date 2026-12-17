"""Unit regression tests for lifecycle, interruption and verification edge cases (no VM)."""
import io
import os
import subprocess
import sys
import threading
import time
from contextlib import redirect_stdout
from unittest import mock

from labvm import build, cli, core, verify, vm
from tests.test_unit import CFG, GOOD_FACTS, LabTestCase

ROOT = str(core.ROOT)


def quiet(fn, *a, **kw):
    buf = io.StringIO()
    with redirect_stdout(buf):
        result = fn(*a, **kw)
    return result, buf.getvalue()


class FakeProc:
    def __init__(self, wait_effects=()):
        self.pid, self.killed, self.waits = 999999, False, list(wait_effects)

    def poll(self):
        return None if not self.killed else -9

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        if self.waits:
            raise self.waits.pop(0)
        return -9


class StartTests(LabTestCase):
    def preflight(self, d):
        (d / 'disk.raw').write_bytes(b'')
        (d / 'efi.vars').write_bytes(b'')
        return [mock.patch.object(cli, 'load_config', return_value=CFG),
                mock.patch.object(cli, 'check_host'), mock.patch.object(cli, 'check_vfkit', return_value='ok'),
                mock.patch.object(cli, 'unrecorded', return_value=None),
                mock.patch.object(build, 'check_baseline', return_value={'disk.raw': 'abc'}),
                mock.patch.object(build, 'instance_origin', return_value=('abc', True)),
                mock.patch.object(cli, 'disk_ok')]

    def test_already_running_is_verified_not_assumed(self):           # item 1
        self.make_instance()
        for code in (0, 1, 2):
            with mock.patch.object(cli, 'running', return_value={'pid': 1}), \
                    mock.patch.object(cli.verify_mod, 'verify', return_value=(code, [])) as v, \
                    mock.patch.object(cli, 'stop') as stop:
                self.assertEqual(quiet(cli.cmd_start, 'lab')[0], code)
            v.assert_called_once_with('lab')
            stop.assert_not_called()                     # someone else's running VM is left alone

    def test_termination_during_start_stops_the_vm(self):              # item 2
        d = self.make_instance()
        patches = self.preflight(d) + [
            mock.patch.object(cli, 'running', return_value=None),
            mock.patch.object(cli, 'launch', return_value={'pid': 1, 'pty': '/dev/ttys001'}),
            mock.patch.object(cli.console, 'wait_ready', side_effect=cli.Terminated(15)),
            mock.patch.object(cli, 'stop')]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        with self.assertRaises(cli.Terminated), redirect_stdout(io.StringIO()):
            cli.cmd_start('lab')
        cli.stop.assert_called_once_with('lab')

    def test_start_refuses_disk_from_other_baseline(self):             # item 6
        d = self.make_instance()
        patches = self.preflight(d)[:4] + [
            mock.patch.object(cli, 'running', return_value=None),
            mock.patch.object(build, 'check_baseline', return_value={'disk.raw': 'new' * 8, 'built': 'x'}),
            mock.patch.object(cli, 'launch', side_effect=AssertionError('must not launch'))]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        for origin in (None, {'disk.raw': 'old' * 8}):
            if origin:
                core.write_json(d / 'baseline.json', origin)
            with self.subTest(origin=origin), self.assertRaises(core.LabError) as e, redirect_stdout(io.StringIO()):
                cli.cmd_start('lab')
            self.assertIn('run: make reset NAME=lab', str(e.exception))
        build.record_origin(d, {'disk.raw': 'new' * 8})
        self.assertEqual(build.instance_origin('lab', {'disk.raw': 'new' * 8}), ('new' * 8, True))

    def test_status_shows_instance_baseline(self):                     # item 6
        d = self.make_instance()
        (d / 'disk.raw').write_bytes(b'')
        core.write_json(core.state_dir('baseline') / 'meta.json', {'disk.raw': 'cur' * 8, 'built': 'today'})
        with mock.patch.object(cli, 'load_config', return_value=CFG):
            core.write_json(d / 'baseline.json', {'disk.raw': 'old' * 8})
            self.assertIn('STALE (run: make reset NAME=lab)', quiet(cli.cmd_status, 'lab')[1])
            core.write_json(d / 'baseline.json', {'disk.raw': 'cur' * 8})
            self.assertIn('up to date', quiet(cli.cmd_status, 'lab')[1])


class InterruptTests(LabTestCase):
    def test_sigterm_and_sighup_become_exceptions_so_cleanup_runs(self):   # item 2
        script = ('import os, signal, sys, time\n'
                  f'sys.path.insert(0, {ROOT!r})\n'
                  'from labvm import cli\n'
                  'def victim(_name):\n'
                  '    try:\n'
                  '        os.kill(os.getpid(), int(sys.argv[1]))\n'
                  '        time.sleep(5)\n'
                  '    finally:\n'
                  '        print("cleanup ran", flush=True)\n'
                  'cli.COMMANDS["stop"] = victim\n'
                  'sys.exit(cli.main(["stop", "lab"]))\n')
        for sig in (15, 1):
            with self.subTest(sig=sig):
                r = subprocess.run([sys.executable, '-I', '-c', script, str(sig)], capture_output=True, text=True,
                                   timeout=30)
                self.assertEqual((r.returncode, r.stdout.strip()), (128 + sig, 'cleanup ran'), r.stderr)

    def test_build_vm_killed_when_wait_is_interrupted(self):           # item 2
        for exc in (KeyboardInterrupt(), cli.Terminated(15)):
            proc = FakeProc([exc])
            with self.subTest(exc=exc), self.assertRaises(type(exc)):
                vm.wait_exit(proc, 60)
            self.assertTrue(proc.killed)
        proc = FakeProc([subprocess.TimeoutExpired('vfkit', 1)])
        with self.assertRaises(core.LabError):
            vm.wait_exit(proc, 1)
        self.assertTrue(proc.killed)

    def test_launch_kills_child_if_interrupted_before_recording(self):  # item 3
        d = self.make_instance()
        proc = FakeProc()

        def fake_spawn(argv, cwd, log):
            log.write_text('')
            return proc
        with mock.patch.object(vm, 'spawn', side_effect=fake_spawn), \
                mock.patch.object(vm.time, 'sleep', side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            vm.launch('lab', CFG, self.lock)
        self.assertTrue(proc.killed)
        self.assertFalse((d / 'vm.json').exists())


class OrphanTests(LabTestCase):
    def test_status_never_says_stopped_while_something_holds_the_disk(self):   # item 3
        d = self.make_instance()
        (d / 'disk.raw').write_bytes(b'')
        with mock.patch.object(cli, 'load_config', return_value=CFG):
            for procs, xpcs, want in (([{'pid': 4242}], [], 'unrecorded vfkit pid [4242]'),
                                      ([], [4343], 'XPC pid [4343] still holds the disk')):
                with self.subTest(want=want), mock.patch.object(cli, 'vm_procs', return_value=procs), \
                        mock.patch.object(cli, 'xpc_pids', return_value=xpcs):
                    code, out = quiet(cli.cmd_status, 'lab')
                self.assertEqual(code, 1)
                self.assertIn('NOT STOPPED', out)
                self.assertIn(want, out)

    def test_stop_recovers_unrecorded_vfkit(self):                      # item 3
        self.make_instance()
        orphan = {'pid': 4242, 'start': '1.0'}
        with mock.patch.object(vm, 'vm_procs', side_effect=[[orphan], [orphan], [], [], []]), \
                mock.patch.object(vm, 'xpc_pids', return_value=[]), \
                mock.patch.object(vm.os, 'kill') as kill:
            self.assertTrue(vm.stop('lab'))
        kill.assert_called_once_with(4242, vm.signal.SIGTERM)

    def test_lab_vfkit_identification(self):                            # items 3 and 4
        dl = core.state_dir('downloads').resolve()
        self.assertTrue(vm.is_lab_vfkit(str(dl / 'vfkit-v0.6.4')))
        self.assertTrue(vm.is_lab_vfkit(str(dl / 'vfkit-v0.7.0')))       # a bumped pin still counts
        for exe in ('/usr/local/bin/vfkit-v0.6.4', str(dl / 'vfkit'), str(dl / 'vfkit-v0.6.4;x'),
                    str(dl / 'sub' / 'vfkit-v0.6.4'), str(self.tmp / 'vfkit-v0.6.4'), None):
            with self.subTest(exe=exe):
                self.assertFalse(vm.is_lab_vfkit(exe))


class MakefileTests(LabTestCase):
    def test_environment_cannot_retarget_name(self):                    # item 5
        env = dict(core.LAUNCH_ENV, NAME='victim-from-env')
        for target in ('destroy', 'reset', 'stop'):
            with self.subTest(target=target):
                r = subprocess.run(['/usr/bin/make', '-n', '-C', ROOT, target], env=env, capture_output=True,
                                   text=True)
                self.assertIn(f"bin/lab {target} 'lab'", r.stdout)
                self.assertNotIn('victim-from-env', r.stdout)
                r = subprocess.run(['/usr/bin/make', '-n', '-C', ROOT, target, 'NAME=chosen'], env=env,
                                   capture_output=True, text=True)
                self.assertIn(f"bin/lab {target} 'chosen'", r.stdout)


class BuildTests(LabTestCase):
    def test_concurrent_creates_build_once(self):                       # item 8
        state = {'active': 0, 'max': 0, 'builds': 0, 'meta': None}

        def fake_build(cfg, lock_bytes, lock):
            state['active'] += 1
            state['max'] = max(state['max'], state['active'])
            time.sleep(0.5)
            state['builds'] += 1
            state['meta'] = {'built': 'x'}
            state['active'] -= 1
            return state['meta']

        def fake_check(cfg, lock_bytes):
            if state['meta'] is None:
                raise core.LabError('missing')
            return state['meta']
        with mock.patch.object(build, 'build_baseline', side_effect=fake_build), \
                mock.patch.object(build, 'check_baseline', side_effect=fake_check), redirect_stdout(io.StringIO()):
            threads = [threading.Thread(target=build.ensure_baseline, args=(CFG, b'x')) for _ in range(3)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual((state['max'], state['builds']), (1, 1))

    def test_resolve_errors_do_not_echo_raw_guest_text(self):           # item 7
        console = "LAB-URI 'file:/var/lib/lab-repo/debian/pool/x%1b%5d52%3bc%3beA%3d%3d%07y.deb' x.deb 1 \n"
        with mock.patch.object(build, 'fetch_all', return_value=(None, [])), \
                mock.patch.object(build, 'boot_build', return_value=(self.tmp, console)), \
                self.assertRaises(core.LabError) as e, redirect_stdout(io.StringIO()):
            build.lock_packages()
        self.assertNotIn('\x1b', str(e.exception))
        self.assertNotIn('\x07', str(e.exception))


class HostCheckTests(LabTestCase):
    """Negative cases for host checks that a healthy VM never shows (item 9, 10)."""

    def setUp(self):
        super().setUp()
        self.d = self.make_instance()
        with open(self.d / 'disk.raw', 'wb') as f:
            f.write(b'\0' * 512 + b'EFI PART')
            f.truncate(CFG['disk_gib'] << 30)
        self.vf = vm.vfkit_path(self.lock)
        self.vf.write_bytes(b'not the pinned vfkit')
        self.rec = {'pid': 4242, 'exe': str(self.vf.resolve()), 'argv': vm.render_argv('lab', CFG, self.lock),
                    'start': '1.0', 'pty': '/dev/ttys001', 'env': ['PATH=/usr/bin:/bin:/usr/sbin:/sbin']}

    def check(self, rec=None, lsof_rows=None):
        with mock.patch.object(verify, 'xpc_pids', return_value=[4343]), \
                mock.patch.object(verify, 'lsof', return_value=lsof_rows or [
                    (4242, 'cwd', 'DIR', str(self.d)), (4343, '0r', 'CHR', '/dev/null')]):
            return {r.id: r for r in verify.host_checks('lab', rec or self.rec, CFG, self.lock)}

    def test_baseline_of_this_fixture(self):
        r = self.check()
        self.assertEqual({c: r[c].status for c in ('H-ARGV', 'H-DEVICES', 'H-ENV', 'H-DISK', 'H-FILES')},
                         dict.fromkeys(('H-ARGV', 'H-DEVICES', 'H-ENV', 'H-DISK', 'H-FILES'), 'PASS'))

    def test_env_fails(self):
        for env in (self.rec['env'] + ['LAB_CANARY_X=1'], self.rec['env'] + ['SSH_AUTH_SOCK=/x'], []):
            with self.subTest(env=env):
                self.assertEqual(self.check(dict(self.rec, env=env))['H-ENV'].status, 'FAIL')

    def test_binary_fails(self):
        r = self.check()['H-BINARY']                    # tampered file at the pinned path
        self.assertEqual(r.status, 'FAIL')
        self.assertIn('sha256', r.evidence)
        other = core.state_dir('downloads') / 'vfkit-v0.0.1'    # a lab vfkit, but not the current pin
        self.assertEqual(self.check(dict(self.rec, exe=str(other.resolve())))['H-BINARY'].status, 'FAIL')

    def test_disk_fails(self):
        disk = self.d / 'disk.raw'
        os.truncate(disk, (CFG['disk_gib'] << 30) + 512)
        self.assertEqual(self.check()['H-DISK'].status, 'FAIL')
        os.truncate(disk, CFG['disk_gib'] << 30)
        with open(disk, 'r+b') as f:
            f.write(b'QFI\xfb' + b'\0' * 1020)          # qcow2 magic, no GPT
        self.assertEqual(self.check()['H-DISK'].status, 'FAIL')

    def test_nameless_descriptor_is_unexpected(self):                   # item 10
        rows = verify.parse_lsof('p4242\nfcwd\ntDIR\nn/\nf7\ntunix\np4343\nf0r\ntCHR\nn/dev/null\n')
        self.assertIn((4242, '7', 'unix', ''), rows)
        self.assertEqual(len(rows), 3)
        r = self.check(lsof_rows=[(4242, 'cwd', 'DIR', str(self.d)), (4242, '9', 'REG', ''),
                                  (4343, '0r', 'CHR', '/dev/null')])
        self.assertEqual(r['H-FILES'].status, 'FAIL')

    def test_evidence_paths_are_shortened(self):
        line = verify.Result('H-X', 'FAIL', f'{core.LAB}/instances/lab/disk.raw', 'host').line()
        self.assertIn('.lab/instances/lab/disk.raw', line)
        self.assertNotIn(str(core.LAB), line)


class GuestPortTests(LabTestCase):
    def test_ports_need_an_explicit_listing(self):                      # item 9
        facts = {k: v for k, v in GOOD_FACTS.items() if k not in ('vport', 'vportscan')}
        st = {r.id: r.status for r in verify.guest_checks(facts, CFG, 'n0nce')}
        self.assertEqual(st['G-PORTS'], 'NOT RUN')
        st = {r.id: r.status for r in verify.guest_checks(dict(GOOD_FACTS, vportscan=['2']), CFG, 'n0nce')}
        self.assertEqual(st['G-PORTS'], 'FAIL')
