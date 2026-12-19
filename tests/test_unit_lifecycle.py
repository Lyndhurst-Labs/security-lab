"""Unit regression tests for lifecycle, interruption and verification edge cases (no VM)."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from labvm import build, cli, core, verify, vm
from tests.test_unit import CFG, GOOD_FACTS, LabTestCase

ROOT = str(core.ROOT)


def quiet(fn, *a, **kw):
    buf = io.StringIO()
    with redirect_stdout(buf):
        result = fn(*a, **kw)
    return result, buf.getvalue()


# Any wording in status output that could be read as "this VM was verified".
POSITIVE_CLAIM = r'(?i)(?<!not )(verified|attested)|\bpass(ed)?\b'


def start_note(name):
    """The one line `start` writes when it could not verify a VM it found (and so did not stop)."""
    return (f'{name}: NOT verified: this command did not start the VM it found, so it did not stop it; the VM may '
            f'still be running (see: make status NAME={name}; to stop it: make stop NAME={name})\n')


@contextlib.contextmanager
def captured_stderr():
    """stderr as a string, the start note included. The note goes straight to stderr's file descriptor,
    past sys.stderr's buffer, so a redirect alone cannot see it: its writer is routed into the same
    buffer, which keeps the order. The writer itself is tested on real pipes (NoteWriterTests) and in
    real processes (StartExitCodeTests)."""
    err = io.StringIO()
    with contextlib.redirect_stderr(err), mock.patch.object(cli, 'write_stderr_unbuffered', side_effect=err.write):
        yield err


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
                    mock.patch.object(cli, 'stop') as stop, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(quiet(cli.cmd_start, 'lab')[0], code)
            v.assert_called_once_with('lab')
            stop.assert_not_called()                     # someone else's running VM is left alone

    def assert_one_note(self, err, name='lab'):
        """stderr holds the note exactly once, as one line, and nothing claims the VM is still running."""
        self.assertEqual(err.count(start_note(name)), 1, err)
        self.assertEqual(len([line for line in err.splitlines() if 'NOT verified:' in line]), 1, err)
        self.assertNotIn('STILL RUNNING', err)

    def test_already_running_and_not_verified_is_noted_never_stopped(self):
        """The verify code is returned as it is; 1 and 2 add the note on stderr, 0 adds nothing."""
        for name in ('lab', 'selftest-unit'):
            self.make_instance(name)
            for code in (0, 1, 2):
                with self.subTest(name=name, code=code), mock.patch.object(cli, 'running', return_value={'pid': 1}), \
                        mock.patch.object(cli.verify_mod, 'verify', return_value=(code, [])), \
                        mock.patch.object(cli, 'stop') as stop:
                    with captured_stderr() as err:
                        self.assertEqual(quiet(cli.cmd_start, name)[0], code)
                    stop.assert_not_called()
                    self.assertEqual(err.getvalue(), start_note(name) if code else '')

    def test_vm_gone_by_the_time_verify_looks_is_not_called_running(self):
        """start sees a recorded VM, which is gone when the real verify looks: every check is NOT RUN, and
        the note says only that the VM may still be running."""
        self.make_instance()
        out = io.StringIO()
        with mock.patch.object(cli, 'running', return_value={'pid': 1}), \
                mock.patch.object(verify, 'running', return_value=None), \
                mock.patch.object(cli, 'stop') as stop, redirect_stdout(out), captured_stderr() as err:
            code = cli.cmd_start('lab')
        self.assertEqual(code, 2)
        stop.assert_not_called()
        checks = [line for line in out.getvalue().splitlines() if line.startswith('NOT RUN ')]
        self.assertEqual(len(checks), len(verify.HOST + verify.GUEST_IDS))
        self.assertTrue(all(line.endswith('no recorded VM is running (see: make status NAME=lab)') for line in checks),
                        out.getvalue())
        self.assertEqual(err.getvalue(), start_note('lab'))
        self.assertNotIn('STILL RUNNING', out.getvalue())

    def test_verify_error_on_a_found_vm_is_noted_and_propagates(self):
        """verify raising on the VM start found: the note is printed, the same exception propagates, and
        main() reports it and exits as it did before the note existed."""
        SignalState.keep_signal_handlers(self)          # main() installs the CLI's signal handlers
        self.make_instance()
        for exc, exit_code in ((core.LabError('cannot read the command line of lab vfkit pid 1'), 1),
                               (OSError(5, 'Input/output error'), 1), (KeyboardInterrupt(), 130),
                               (cli.Terminated(15), 143)):
            with self.subTest(exc=repr(exc)), mock.patch.object(cli, 'running', return_value={'pid': 1}), \
                    mock.patch.object(verify, 'running', side_effect=exc), mock.patch.object(cli, 'stop') as stop:
                with captured_stderr() as err, self.assertRaises(type(exc)) as raised:
                    quiet(cli.cmd_start, 'lab')
                self.assertIs(raised.exception, exc)
                self.assertEqual(err.getvalue(), start_note('lab'))
                with captured_stderr() as err, redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(['start', 'lab']), exit_code)
                self.assert_one_note(err.getvalue())
                if exit_code == 1:              # the note, then main()'s report of the original error
                    self.assertEqual(err.getvalue(), start_note('lab') + f'lab: error: {exc}\n')
                stop.assert_not_called()

    def test_failing_stdout_does_not_cost_the_note(self):
        """stdout's reader gone: when start's own first line cannot be written, the error still propagates
        and the note is still attempted; a failing flush of verify's lines does not hold the note back."""
        class FlushFails(io.StringIO):              # buffered stdout whose reader has gone (a closed pipe)
            def flush(self):
                raise BrokenPipeError(32, 'Broken pipe')
        self.make_instance()
        for code in (1, 2):
            with self.subTest(code=code), mock.patch.object(cli, 'running', return_value={'pid': 1}), \
                    mock.patch.object(cli.verify_mod, 'verify', return_value=(code, [])) as v, \
                    mock.patch.object(cli, 'stop') as stop:
                with redirect_stdout(FlushFails()), captured_stderr() as err:
                    self.assertEqual(cli.cmd_start('lab'), code)
                self.assertEqual(err.getvalue(), start_note('lab'))
                out = BrokenStdout()                    # unbuffered stdout: the first print itself fails
                out.broken = True
                with redirect_stdout(out), captured_stderr() as err, self.assertRaises(BrokenPipeError):
                    cli.cmd_start('lab')
                self.assertEqual(err.getvalue(), start_note('lab'))
                self.assertEqual(v.call_count, 1)        # the second start never reached verify
                stop.assert_not_called()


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

    def test_status_of_a_running_vm_attests_nothing(self):
        """A start killed after recording the VM leaves output identical to a verified VM's: status
        must say that "running" attests nothing, and must not claim any verification."""
        for name in ('lab', 'selftest-unit'):
            d = self.make_instance(name)
            (d / 'disk.raw').write_bytes(b'')
            rec = {'pid': 4242, 'pty': '/dev/ttys001', 'argv': vm.render_argv(name, CFG, self.lock)}
            with self.subTest(name=name), mock.patch.object(cli, 'load_config', return_value=CFG), \
                    mock.patch.object(cli, 'running', return_value=rec):
                code, out = quiet(cli.cmd_status, name)
                self.assertEqual(code, 0)
                self.assertEqual(out.splitlines()[0], f'{name}: running, pid 4242, console /dev/ttys001')
                notes = [line for line in out.splitlines() if 'isolation: NOT ATTESTED' in line]
                self.assertEqual(len(notes), 1, out)
                for part in ('"running" only means a recorded vfkit process exists',
                             'status neither checks isolation nor remembers a past check',
                             f'(run: make verify NAME={name})'):
                    self.assertIn(part, notes[0])
                self.assertNotRegex(out, POSITIVE_CLAIM)

    def test_status_of_a_stopped_instance_has_no_attestation_line(self):
        d = self.make_instance()
        (d / 'disk.raw').write_bytes(b'')
        with mock.patch.object(cli, 'load_config', return_value=CFG), \
                mock.patch.object(cli, 'vm_procs', return_value=[]), mock.patch.object(cli, 'xpc_pids', return_value=[]):
            code, out = quiet(cli.cmd_status, 'lab')
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith('lab: stopped\n'), out)
        self.assertNotIn('isolation:', out)
        self.assertNotIn('make verify', out)
        self.assertNotRegex(out, POSITIVE_CLAIM)


class NoteWriterTests(LabTestCase):
    """The writer behind the start note, on real pipes: straight to stderr's descriptor, nothing left in a
    Python buffer (which the interpreter would fail to flush at exit: status 120), never raising."""

    def test_writes_through_and_never_raises(self):
        r, w = os.pipe()
        try:
            with open(w, 'w') as stream, mock.patch.object(sys, 'stderr', stream):
                cli.write_stderr_unbuffered('lab: one\n')
                self.assertEqual(os.read(r, 100), b'lab: one\n')        # there without any flush
                real, text = os.write, 'lab: short writes\n'
                with mock.patch.object(cli.os, 'write', side_effect=lambda fd, b: real(fd, b[:4])) as short:
                    cli.write_stderr_unbuffered(text)
                self.assertEqual(os.read(r, 100), text.encode())         # a short write is continued
                self.assertEqual(short.call_count, -(-len(text) // 4))
                with mock.patch.object(cli.os, 'write', return_value=0) as stuck:
                    cli.write_stderr_unbuffered('lab: nothing accepted\n')
                stuck.assert_called_once()                               # gives up instead of spinning
                os.close(r)
                r = None
                cli.write_stderr_unbuffered('lab: reader gone\n')        # EPIPE: dropped, not raised
        finally:
            if r is not None:
                os.close(r)
        # No descriptor to write to: stderr None (fd 2 was closed at startup, so fd 2 may now be some
        # other file this process opened) or an in-memory stream. Dropped, not raised.
        for stream in (None, io.StringIO()):
            with self.subTest(stream=stream), mock.patch.object(sys, 'stderr', stream), \
                    mock.patch.object(cli.os, 'write', side_effect=AssertionError('must not write')):
                cli.write_stderr_unbuffered('lab: x\n')


class StartExitCodeTests(LabTestCase):
    """The exit status of a real `lab start` process (stubbed: no VM) on a VM it found, with stdout or stderr
    a pipe whose reader has gone. The note must not change it. Measured before the note existed (3b13f57):
    stderr gone 0/1/2; stdout gone 120 for every result (the interpreter's own failed flush of buffered
    stdout at exit); stdout gone and unbuffered (-u) 1, from main()'s report of the failed first print."""

    NAME = 'selftest-pipe'
    DRIVER = '\n'.join((
        'import sys',
        'from pathlib import Path',
        'from unittest import mock',
        'root, lab, code = sys.argv[1], sys.argv[2], int(sys.argv[3])',
        'sys.path.insert(0, root)',
        'from labvm import cli, core',
        'mock.patch.object(core, "LAB", Path(lab)).start()',
        'def verify(name):',
        '    for i in range(21):',
        '        print(f"NOT RUN  CHECK-{i:<8} [host] synthetic evidence for this exit-code test")',
        '    print(f"{name}: ISOLATION NOT VERIFIED")',
        '    return code, []',
        'mock.patch.object(cli.verify_mod, "verify", side_effect=verify).start()',
        'mock.patch.object(cli, "running", return_value={"pid": 1}).start()',
        'mock.patch.object(cli, "stop", side_effect=AssertionError("stop must not be called")).start()',
        'sys.exit(cli.main(["start", sys.argv[4]]))'))

    def setUp(self):
        super().setUp()
        self.make_instance(self.NAME)

    def start(self, code, stdout_gone=False, stderr_gone=False, unbuffered=False):
        """(exit status, stdout, stderr) of the driver; a stream whose reader is gone is not captured."""
        fds, gone = {}, []
        for stream, is_gone in (('stdout', stdout_gone), ('stderr', stderr_gone)):
            if is_gone:
                r, w = os.pipe()
                os.close(r)
                fds[stream] = w
                gone.append(w)
            else:
                fds[stream] = subprocess.PIPE
        try:
            p = subprocess.run(['/usr/bin/python3', '-I'] + (['-u'] if unbuffered else []) +
                               ['-c', self.DRIVER, ROOT, str(core.LAB), str(code), self.NAME],
                               stdout=fds['stdout'], stderr=fds['stderr'], timeout=60)
        finally:
            for w in gone:
                os.close(w)
        return p.returncode, (p.stdout or b'').decode(), (p.stderr or b'').decode()

    def test_stderr_gone(self):
        for code in (0, 1, 2):
            with self.subTest(code=code):
                self.assertEqual(self.start(code, stderr_gone=True)[0], code)

    def test_stdout_gone(self):
        for code in (0, 1, 2):
            with self.subTest(code=code):
                status, _, err = self.start(code, stdout_gone=True)
                self.assertEqual(status, 120)                  # as before the note existed
                self.assertEqual(err.count(start_note(self.NAME)), 1 if code else 0, err)

    def test_stdout_gone_unbuffered(self):
        # start's first line fails, so verify is never reached: the note, then main()'s report (prefix `lab:`)
        self.assertEqual(self.start(2, stdout_gone=True, unbuffered=True),
                         (1, '', start_note(self.NAME) + 'lab: error: [Errno 32] Broken pipe\n'))

    def test_streams_fine(self):
        for code in (0, 1, 2):
            with self.subTest(code=code):
                status, out, err = self.start(code)
                self.assertEqual((status, err), (code, start_note(self.NAME) if code else ''))
                self.assertIn(f'{self.NAME}: ISOLATION NOT VERIFIED', out)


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

    def test_status_of_an_unrecorded_vm_says_no_verification_applies(self):
        for name in ('lab', 'selftest-unit'):
            d = self.make_instance(name)
            (d / 'disk.raw').write_bytes(b'')
            for procs, xpcs in (([{'pid': 4242}], []), ([], [4343])):
                with self.subTest(name=name, procs=procs, xpcs=xpcs), \
                        mock.patch.object(cli, 'load_config', return_value=CFG), \
                        mock.patch.object(cli, 'vm_procs', return_value=procs), \
                        mock.patch.object(cli, 'xpc_pids', return_value=xpcs):
                    code, out = quiet(cli.cmd_status, name)
                    self.assertEqual(code, 1)
                    self.assertTrue(out.startswith(f'{name}: NOT STOPPED: '), out)
                    self.assertIn(f'(run: make stop NAME={name})', out.splitlines()[0])     # kept as it was
                    notes = [line for line in out.splitlines() if 'isolation: NOT ATTESTED' in line]
                    self.assertEqual(len(notes), 1, out)
                    self.assertIn('No verification applies to this VM', notes[0])
                    self.assertIn(f'(run: make stop NAME={name})', notes[0])
                    self.assertNotIn('make verify', out)        # verify cannot see an unrecorded VM
                    self.assertNotRegex(out, POSITIVE_CLAIM)

    def test_verify_without_a_recorded_vm_does_not_say_none_is_running(self):
        """An unrecorded VM may well be running (start killed before vm.json): every check is NOT RUN,
        and the evidence says what is actually known, with a hint for this instance."""
        for name in ('lab', 'selftest-unit'):
            self.make_instance(name)
            with self.subTest(name=name):
                (code, results), out = quiet(verify.verify, name)
                self.assertEqual(code, 2)
                self.assertEqual(len(results), len(verify.HOST + verify.GUEST_IDS))
                self.assertEqual({(r.status, r.evidence) for r in results},
                                 {('NOT RUN', f'no recorded VM is running (see: make status NAME={name})')})
                rows = [line for line in out.splitlines() if line.startswith('NOT RUN ')]
                self.assertEqual(len(rows), len(results))
                self.assertTrue(all(line.endswith(f'(see: make status NAME={name})') for line in rows), out)
                self.assertNotIn('VM not running', out)
                self.assertIn(f'{name}: ISOLATION NOT VERIFIED (0 FAIL, 21 NOT RUN)', out)
                self.assertEqual(quiet(cli.cmd_verify, name)[0], 2)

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
            def create():           # what cmd_create does: the build lock around ensure_baseline
                with build.build_lock():
                    build.ensure_baseline(CFG, core.LOCKFILE.read_bytes())   # it parses these bytes
            threads = [threading.Thread(target=create) for _ in range(3)]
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


class HostFixture(LabTestCase):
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

    def healthy_rows(self, rec=None):
        """What lsof lists for a healthy VM (shape measured on a real one)."""
        rec, d = rec or self.rec, self.d
        v, x = rec['pid'], 4343
        return [(v, 'cwd', 'DIR', str(d)), (v, 'txt', 'REG', rec['exe']), (v, 'txt', 'REG', '/usr/lib/dyld'),
                (v, '0', 'CHR', '/dev/null'), (v, '1', 'REG', str(d / 'vfkit.log')), (v, '2', 'REG', str(d / 'vfkit.log')),
                (v, '3', 'KQUEUE', 'count=0, state=0xa'), (v, '4', 'CHR', '/dev/ptmx'), (v, '5', 'CHR', rec['pty']),
                (v, '6', 'PIPE', '->0x2'), (v, '7', 'PIPE', '->0x1'), (x, 'cwd', 'DIR', '/'), (x, 'txt', 'REG', core.XPC_EXE),
                (x, 'txt', 'REG', '/usr/share/icu/icudt78l.dat'), (x, 'txt', 'REG', str(d / 'efi.vars')),
                (x, '0', 'CHR', '/dev/null'), (x, '3', 'CHR', '/dev/ptmx'), (x, '5', 'REG', str(d / 'disk.raw'))]

    def check(self, rec=None, lsof_rows=None):
        rows = self.healthy_rows(rec) if lsof_rows is None else lsof_rows
        with mock.patch.object(verify, 'xpc_pids', return_value=[4343]), \
                mock.patch.object(verify, 'lsof', return_value=(rows, None)):
            return {r.id: r for r in verify.host_checks('lab', rec or self.rec, CFG, self.lock)}


class HostCheckTests(HostFixture):
    """Negative cases for host checks that a healthy VM never shows (item 9, 10)."""

    def test_baseline_of_this_fixture(self):
        r = self.check()
        ids = ('H-ARGV', 'H-DEVICES', 'H-ENV', 'H-DISK', 'H-FILES', 'H-SOCKETS')
        self.assertEqual({c: r[c].status for c in ids}, dict.fromkeys(ids, 'PASS'))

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
        r = self.check(lsof_rows=self.healthy_rows() + [(4242, '9', 'REG', '')])
        self.assertEqual(r['H-FILES'].status, 'FAIL')

    def test_evidence_paths_are_shortened(self):
        line = verify.Result('H-X', 'FAIL', f'{core.LAB}/instances/lab/disk.raw', 'host').line()
        self.assertIn('.lab/instances/lab/disk.raw', line)
        self.assertNotIn(str(core.LAB), line)


class GuestPortTests(LabTestCase):
    def test_ports_need_an_explicit_listing(self):                      # item 9
        facts = {k: v for k, v in GOOD_FACTS.items() if k not in ('vport', 'vport_n')}
        st = {r.id: r.status for r in verify.guest_checks(facts, CFG, 'n0nce')}
        self.assertEqual(st['G-PORTS'], 'NOT RUN')
        st = {r.id: r.status for r in verify.guest_checks(dict(GOOD_FACTS, vport_n=['2']), CFG, 'n0nce')}
        self.assertEqual(st['G-PORTS'], 'FAIL')


# ---- review findings: regression tests ------------------------------------------------
class SignalState:
    """Saves and restores this process's handlers for SIGINT/SIGTERM/SIGHUP around a test that
    installs the CLI's handlers or lets one of them fire."""

    def keep_signal_handlers(self):
        old = {s: core.signal.getsignal(s) for s in core.SIGNALS}
        self.addCleanup(lambda: [core.signal.signal(s, h) for s, h in old.items()])
        self.addCleanup(core._held.update, on=False, pending=None)
        self.addCleanup(vm.CHILDREN.clear)
        self.addCleanup(cli.UNVERIFIED.clear)


class BrokenStdout(io.StringIO):
    """stdout whose reader has gone away once `broken` is set (a closed pipe)."""
    broken = False

    def write(self, s):
        if self.broken:
            raise BrokenPipeError(32, 'Broken pipe')
        return super().write(s)


class StartCleanupTests(LabTestCase, SignalState):
    """Finding 1: from before the launch until verification succeeded, every way out stops the VM."""

    preflight = StartTests.preflight

    def setUp(self):
        super().setUp()
        self.keep_signal_handlers()
        self.d = self.make_instance()
        for p in self.preflight(self.d) + [mock.patch.object(cli, 'running', return_value=None)]:
            p.start()
            self.addCleanup(p.stop)
        self.stop = mock.patch.object(cli, 'stop').start()
        self.addCleanup(mock.patch.stopall)
        self.rec = {'pid': 1, 'pty': '/dev/ttys001'}

    def test_output_failure_right_after_launch_stops_the_vm(self):
        out = BrokenStdout()

        def launched(*_a):
            out.broken = True                       # e.g. `make start | head -1` has exited
            return self.rec
        with mock.patch.object(cli, 'launch', side_effect=launched), redirect_stdout(out), \
                self.assertRaises(BrokenPipeError):
            cli.cmd_start('lab')
        self.stop.assert_called_once_with('lab')

    def test_interruption_at_every_stage_stops_the_vm(self):
        def signal_on_progress(*a, **_kw):      # SIGTERM between the launch and the guest wait
            if 'waiting for guest' in str(a[0]):
                raise cli.Terminated(15)
        ok = mock.patch.object(cli.console, 'wait_ready', return_value=True)
        stages = {'wait for guest': [mock.patch.object(cli, 'launch', return_value=self.rec),
                                     mock.patch.object(cli.console, 'wait_ready', side_effect=cli.Terminated(1))],
                  'verify': [mock.patch.object(cli, 'launch', return_value=self.rec), ok,
                             mock.patch.object(cli.verify_mod, 'verify', side_effect=KeyboardInterrupt)],
                  'progress print': [mock.patch.object(cli, 'launch', return_value=self.rec),
                                     mock.patch.object(cli, 'print', create=True, side_effect=signal_on_progress)]}
        for stage, patches in stages.items():
            self.stop.reset_mock()
            with self.subTest(stage=stage), self.assertRaises((cli.Terminated, KeyboardInterrupt)):
                for p in patches:
                    p.start()
                try:
                    quiet(cli.cmd_start, 'lab')
                finally:
                    for p in patches:
                        p.stop()
            self.stop.assert_called_once_with('lab')
            self.assertEqual(cli.UNVERIFIED, set())

    def test_interruption_inside_launch_after_spawn_stops_the_vm(self):
        proc = FakeProc()

        def fake_spawn(argv, cwd, log):
            log.write_text('')
            return proc
        with mock.patch.object(vm, 'spawn', side_effect=fake_spawn), \
                mock.patch.object(vm.time, 'sleep', side_effect=cli.Terminated(15)), \
                self.assertRaises(cli.Terminated):
            quiet(cli.cmd_start, 'lab')
        self.assertTrue(proc.killed)
        self.stop.assert_called_once_with('lab')

    def test_signal_during_spawn_is_raised_after_popen_and_the_child_is_killed(self):
        core.handle_signals()
        proc = FakeProc()

        def popen(*_a, **_kw):          # the signal lands while the child is being forked
            core.on_signal(core.signal.SIGTERM, None)
            return proc
        with mock.patch.object(vm.subprocess, 'Popen', side_effect=popen), self.assertRaises(cli.Terminated):
            quiet(cli.cmd_start, 'lab')
        self.assertTrue(proc.killed)
        self.assertNotIn(proc, vm.CHILDREN)
        self.stop.assert_called_once_with('lab')

    def test_failed_verification_stops_the_vm(self):
        with mock.patch.object(cli, 'launch', return_value=self.rec), \
                mock.patch.object(cli.console, 'wait_ready', return_value=True), \
                mock.patch.object(cli.verify_mod, 'verify', return_value=(2, [])), \
                redirect_stdout(io.StringIO()), mock.patch.object(sys, 'stderr', io.StringIO()):
            self.assertEqual(cli.cmd_start('lab'), 2)
        self.stop.assert_called_once_with('lab')
        self.stop.reset_mock()
        with mock.patch.object(cli, 'launch', return_value=self.rec), \
                mock.patch.object(cli.console, 'wait_ready', return_value=True), \
                mock.patch.object(cli.verify_mod, 'verify', return_value=(0, [])):
            self.assertEqual(quiet(cli.cmd_start, 'lab')[0], 0)
        self.stop.assert_not_called()                   # verified: left running
        self.assertEqual(cli.UNVERIFIED, set())

    def test_main_stops_the_vm_when_the_cleanup_itself_is_interrupted(self):
        self.stop.side_effect = [cli.Terminated(15), False]     # first signal lands inside the cleanup
        with mock.patch.object(cli, 'launch', return_value=self.rec), \
                mock.patch.object(cli.console, 'wait_ready', return_value=False), \
                redirect_stdout(io.StringIO()), mock.patch.object(sys, 'stderr', io.StringIO()):
            self.assertEqual(cli.main(['start', 'lab']), 143)
        self.assertEqual(self.stop.call_args_list, [mock.call('lab'), mock.call('lab')])


class SpawnSignalTests(LabTestCase, SignalState):
    def setUp(self):
        super().setUp()
        self.keep_signal_handlers()

    def test_held_signal_is_delivered_after_popen_and_child_keeps_default_handling(self):
        core.handle_signals()
        real = subprocess.Popen

        def popen(*a, **kw):            # a real SIGTERM arrives while the child is being started
            os.kill(os.getpid(), core.signal.SIGTERM)
            return real(*a, **kw)
        with mock.patch.object(vm.subprocess, 'Popen', side_effect=popen), self.assertRaises(cli.Terminated):
            vm.spawn(['/bin/sleep', '30'], self.tmp, self.tmp / 'log')
        (child,) = vm.CHILDREN
        try:
            self.assertIsNone(child.poll(), 'the child must exist when the signal is raised')
            child.send_signal(core.signal.SIGTERM)  # not ignored: no changed disposition was inherited
            self.assertEqual(child.wait(5), -core.signal.SIGTERM)
        finally:
            vm.reap(child)
        self.assertEqual(core.signal.getsignal(core.signal.SIGINT), core.signal.SIG_IGN)   # now terminating

    def test_build_vm_is_killed_when_a_signal_lands_during_spawn(self):
        core.handle_signals()
        proc = FakeProc()

        def spawn(*_a):
            core.on_signal(core.signal.SIGHUP, None)
            return proc
        with mock.patch.object(vm, 'spawn', side_effect=spawn), self.assertRaises(cli.Terminated):
            vm.run_to_exit(['vfkit'], self.tmp, self.tmp / 'log', 60)
        self.assertTrue(proc.killed)


class ResetTests(LabTestCase):
    """Finding 2: a reset either completes or leaves an instance that start refuses."""
    preflight = StartTests.preflight

    def setUp(self):
        super().setUp()
        self.d = self.make_instance()
        b = core.state_dir('baseline')
        (b / 'disk.raw').write_bytes(b'fresh disk')
        (b / 'efi.vars').write_bytes(b'fresh efi')
        self.meta = {'disk.raw': 'cur' * 8, 'built': 'x'}
        for p in [mock.patch.object(cli, 'load_config', return_value=CFG),
                  mock.patch.object(cli, 'stop', return_value=False),
                  mock.patch.object(build, 'check_baseline', return_value=self.meta)]:
            p.start()
            self.addCleanup(p.stop)
        core.write_json(core.state_dir('baseline') / 'meta.json', self.meta)

    def used(self):
        (self.d / 'disk.raw').write_bytes(b'used disk')
        (self.d / 'efi.vars').write_bytes(b'used efi')
        build.record_origin(self.d, self.meta)          # same baseline: provenance alone says "current"

    def start_outcome(self):
        """The LabError start raises, or 'launched' if it got as far as launching."""
        patches = [mock.patch.object(cli, 'check_host'), mock.patch.object(cli, 'check_vfkit', return_value='ok'),
                   mock.patch.object(cli, 'unrecorded', return_value=None),
                   mock.patch.object(cli, 'running', return_value=None), mock.patch.object(cli, 'disk_ok'),
                                                  mock.patch.object(cli, 'launch', side_effect=RuntimeError('launched'))]
        for p in patches:
            p.start()
        try:
            quiet(cli.cmd_start, 'lab')
        except (core.LabError, RuntimeError) as e:
            return str(e)
        finally:
            for p in patches:
                p.stop()

    def test_interrupted_reset_is_refused_until_a_reset_completes(self):
        real_clone, real_rename, real_fsync = cli.clone, Path.rename, cli.fsync_dir

        def fail_on(real, n, exc=OSError('injected')):
            calls = []

            def f(*a):
                calls.append(a)
                if len(calls) == n:
                    raise exc
                return real(*a)
            return f
        steps = {'efi clone': mock.patch.object(cli, 'clone', side_effect=fail_on(real_clone, 2)),
                 'efi replace': mock.patch.object(Path, 'rename', autospec=True, side_effect=lambda s, d: (
                     (_ for _ in ()).throw(OSError('injected')) if str(d).endswith('efi.vars') else real_rename(s, d))),
                 'disk replace (signal)': mock.patch.object(Path, 'rename', autospec=True,
                                                            side_effect=cli.Terminated(15)),
                 'provenance record': mock.patch.object(build, 'record_origin', side_effect=OSError('injected')),
                 'final sync': mock.patch.object(cli, 'fsync_dir', side_effect=fail_on(real_fsync, 2))}
        for step, patch in steps.items():
            with self.subTest(step=step):
                self.used()
                with patch, self.assertRaises((OSError, cli.Terminated)):
                    quiet(cli.cmd_reset, 'lab')
                self.assertIn('last reset did not finish', self.start_outcome())
                self.assertIn('make reset NAME=lab', self.start_outcome())
                self.assertIn('INCOMPLETE RESET', quiet(cli.cmd_status, 'lab')[1])
                self.assertEqual(quiet(cli.cmd_reset, 'lab')[0], 0)          # a later reset completes
                self.assertEqual([(self.d / f).read_bytes() for f in ('disk.raw', 'efi.vars')],
                                 [b'fresh disk', b'fresh efi'])
                self.assertEqual(self.start_outcome(), 'launched')
                self.assertIn('up to date', quiet(cli.cmd_status, 'lab')[1])

    def test_stale_staging_files_do_not_leak_in(self):
        self.used()
        (self.d / 'efi.vars.new').write_bytes(b'stale staged efi')     # from an interrupted reset
        self.assertEqual(quiet(cli.cmd_reset, 'lab')[0], 0)
        self.assertEqual((self.d / 'efi.vars').read_bytes(), b'fresh efi')
        self.assertFalse((self.d / 'efi.vars.new').exists())
        tmp = core.state_dir('instances') / '.other.creating'          # from an interrupted create
        tmp.mkdir()
        (tmp / 'disk.raw').write_bytes(b'stale disk')
        (tmp / 'leftover').write_bytes(b'x')
        with mock.patch.object(build, 'ensure_baseline', return_value=self.meta):
            self.assertEqual(quiet(cli.cmd_create, 'other')[0], 0)
        other = core.instance_dir('other')
        self.assertEqual(sorted(p.name for p in other.iterdir()), ['baseline.json', 'disk.raw', 'efi.vars'])
        self.assertEqual((other / 'disk.raw').read_bytes(), b'fresh disk')


class DiscoveryFailureTests(LabTestCase):
    """Finding 3: a failed or incomplete enumeration raises or is NOT RUN, never "nothing there"."""

    def fail_tool(self, module, tool):
        real = module.run

        def run(argv, **kw):
            if argv[0] == tool:
                return subprocess.CompletedProcess(argv, 1, '', 'injected failure')
            return real(argv, **kw)
        return mock.patch.object(module, 'run', side_effect=run)

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        old = {s: core.signal.getsignal(s) for s in core.SIGNALS}
        try:
            with redirect_stdout(out), mock.patch.object(sys, 'stderr', err), \
                    mock.patch.object(cli, 'launch', side_effect=AssertionError('must not launch')):
                code = cli.main(list(args))
        finally:
            for s, h in old.items():
                core.signal.signal(s, h)
        return code, out.getvalue(), err.getvalue()

    def test_failed_ps_or_disk_lookup_is_an_error_not_not_running(self):
        d = self.make_instance()
        (d / 'disk.raw').write_bytes(b'')
        for label, patch in (('ps', self.fail_tool(core, '/bin/ps')), ('lsof', self.fail_tool(vm, '/usr/sbin/lsof'))):
            for cmd in ('stop', 'status', 'start'):
                with self.subTest(tool=label, cmd=cmd), patch:
                    code, out, err = self.run_main(cmd, 'lab')
                    self.assertEqual(code, 1, out + err)
                    self.assertIn('lab: error: cannot', err)
                    self.assertNotIn('not running', out)
                    self.assertNotIn('lab: stopped', out)

    def test_user_pids_needs_a_successful_listing_with_ourselves(self):
        self.assertIn(os.getpid(), core.user_pids())
        for rc, out in ((1, f'{os.getpid()}\n'), (0, '1\n2\n'), (0, f'{os.getpid()}\nx\n')):
            with self.subTest(rc=rc, out=out), mock.patch.object(core, 'run', return_value=subprocess.CompletedProcess(
                    [], rc, out, '')), self.assertRaises(core.LabError):
                core.user_pids()

    def test_xpc_pids_tells_none_from_failure(self):
        f = self.tmp / 'held.raw'
        f.write_bytes(b'x')
        self.assertEqual(vm.xpc_pids(f), [])                     # real lsof: nobody (but us) holds it
        holder = subprocess.Popen([sys.executable, '-c', 'import sys, time; f = open(sys.argv[1]); '
                                   'print(1, flush=True); time.sleep(30)', str(f)], stdout=subprocess.PIPE)
        try:
            holder.stdout.readline()
            self.assertEqual(vm.xpc_pids(f), [])                 # held, but not by a VM process
            with mock.patch.object(vm, 'exe_path', side_effect=lambda p: None):
                with self.assertRaises(core.LabError):             # a live holder we cannot identify
                    vm.xpc_pids(f)
        finally:
            holder.kill()
            holder.wait()
        for rc, out in ((1, ''), (0, '4343\n')):                 # failed, or our own pid missing
            with self.subTest(rc=rc, out=out), mock.patch.object(vm, 'run', return_value=subprocess.CompletedProcess(
                    [], rc, out, '')), self.assertRaises(core.LabError):
                vm.xpc_pids(f)

    def test_vm_procs_refuses_an_unreadable_lab_vfkit(self):
        vf = str(core.state_dir('downloads').resolve() / 'vfkit-v0.6.4')
        with mock.patch.object(vm, 'user_pids', return_value=[4242]), \
                mock.patch.object(vm, 'exe_path', return_value=vf), mock.patch.object(vm.time, 'sleep'), \
                mock.patch.object(vm, 'identity', return_value=None), self.assertRaises(core.LabError):
            vm.vm_procs('lab')
        with mock.patch.object(vm, 'user_pids', return_value=[4242]), \
                mock.patch.object(vm, 'exe_path', side_effect=[vf, None]), \
                mock.patch.object(vm, 'identity', return_value=None):
            self.assertEqual(vm.vm_procs('lab'), [])                # it exited meanwhile
        # unreadable only for a moment (a process that is exiting): read again instead of failing `stop`
        ident = {'pid': 4242, 'exe': vf, 'argv': [vf, '--device', vm.disk_device('lab')], 'env': [], 'start': '1.0'}
        with mock.patch.object(vm, 'user_pids', return_value=[4242]), \
                mock.patch.object(vm, 'exe_path', return_value=vf), mock.patch.object(vm.time, 'sleep'), \
                mock.patch.object(vm, 'identity', side_effect=[None, None, ident]):
            self.assertEqual(vm.vm_procs('lab'), [ident])


class LsofCompletenessTests(HostFixture):
    """Finding 3: H-FILES / H-SOCKETS need a complete listing of both processes."""

    def as_lsof_text(self, rows):
        text, last = '', None
        for p, fd, t, n in rows:
            if p != last:
                text, last = text + f'p{p}\n', p
            text += f'f{fd}\nt{t}\n' + (f'n{n}\n' if n else '')
        return text

    def host(self, rc, rows, stderr=''):
        done = subprocess.CompletedProcess([], rc, self.as_lsof_text(rows), stderr)
        with mock.patch.object(verify, 'xpc_pids', return_value=[4343]), \
                mock.patch.object(verify, 'run', return_value=done):
            r = {x.id: x for x in verify.host_checks('lab', self.rec, CFG, self.lock)}
        return r['H-FILES'].status, r['H-SOCKETS'].status

    def test_complete_listing_passes(self):
        self.assertEqual(self.host(0, self.healthy_rows()), ('PASS', 'PASS'))

    def test_failed_lsof_with_rows_for_both_pids_is_not_run(self):
        partial = [r for r in self.healthy_rows() if r[1] in ('cwd', '0')]      # both pids, a few rows each
        self.assertEqual({r[0] for r in partial}, {4242, 4343})
        for rc, rows, err in ((1, partial, ''), (1, self.healthy_rows(), ''), (0, self.healthy_rows(), 'lsof: WARNING')):
            with self.subTest(rc=rc, rows=len(rows), err=err):
                self.assertEqual(self.host(rc, rows, err), ('NOT RUN', 'NOT RUN'))

    def test_listing_without_a_known_entry_is_not_run(self):
        d = self.d
        for gone in ((4242, 'txt', 'REG', self.rec['exe']), (4242, '1', 'REG', str(d / 'vfkit.log')),
                     (4242, 'cwd', 'DIR', str(d)), (4343, 'txt', 'REG', core.XPC_EXE),
                     (4343, '5', 'REG', str(d / 'disk.raw'))):
            with self.subTest(missing=gone):
                self.assertEqual(self.host(0, [r for r in self.healthy_rows() if r != gone]), ('NOT RUN', 'NOT RUN'))

    def test_violation_in_a_failed_listing_still_fails(self):
        rows = self.healthy_rows() + [(4242, '9', 'unix', '->0x9'), (4343, '9', 'REG', '/opt/synthetic/secret')]
        self.assertEqual(self.host(1, rows), ('FAIL', 'FAIL'))

    def test_malformed_lsof_output_is_not_run(self):
        done = subprocess.CompletedProcess([], 0, self.as_lsof_text(self.healthy_rows()) + 'zjunk\n', '')
        with mock.patch.object(verify, 'xpc_pids', return_value=[4343]), mock.patch.object(verify, 'run', return_value=done):
            r = {x.id: x.status for x in verify.host_checks('lab', self.rec, CFG, self.lock)}
        self.assertEqual((r['H-FILES'], r['H-SOCKETS']), ('NOT RUN', 'NOT RUN'))

    def test_failed_xpc_lookup_is_not_run(self):
        with mock.patch.object(verify, 'xpc_pids', side_effect=core.LabError('cannot tell')):
            r = {x.id: x.status for x in verify.host_checks('lab', self.rec, CFG, self.lock)}
        self.assertEqual((r['H-FILES'], r['H-SOCKETS']), ('NOT RUN', 'NOT RUN'))


def probe_text(facts, extra=''):
    return ''.join(f'F {k} {v}\n' for k, vs in facts.items() for v in vs) + extra


class GuestFactTests(LabTestCase):
    """Finding 4: malformed, duplicated or incomplete guest observations never become PASS."""

    def statuses(self, text):
        return {r.id: r.status for r in verify.guest_checks(verify.parse_facts(text), CFG, 'n0nce')}

    def test_good_probe_text_passes(self):
        self.assertEqual(set(self.statuses(probe_text(GOOD_FACTS)).values()), {'PASS'})

    def test_valid_credential_hit_next_to_a_malformed_one_fails(self):
        st = self.statuses(probe_text(dict(GOOD_FACTS, envhit=['123 SSH_AUTH_SOCK'], envhit_n=['2']),
                                      'F envhit \x1b[31mgarbage\n'))
        self.assertEqual(st['G-CREDS'], 'FAIL')

    def test_ss_failure_is_not_run(self):
        for ss in (['0'], [], ['1', '1']):
            with self.subTest(ss_ok=ss):
                self.assertEqual(self.statuses(probe_text(dict(GOOD_FACTS, ss_ok=ss)))['G-DOCKERD'], 'NOT RUN')

    def test_count_mismatch_is_not_run(self):
        cases = {'G-VIRTIO': {'virtio_n': ['4']}, 'G-VSOCK': {'virtio_n': ['4']}, 'G-PCI': {'pci_n': ['5']},
                 'G-NETDEV': {'netdev_n': ['3']}, 'G-ROUTES': {'routeget_n': ['4']}, 'G-MOUNTS': {'mount_n': ['4']},
                 'G-BLOCK': {'block_n': ['2']}, 'G-PORTS': {'vport_n': ['0']}, 'G-CREDS': {'envhit_n': []},
                 'G-DOCKERD': {'tcplisten_n': []}}
        for cid, change in cases.items():
            with self.subTest(cid=cid, change=change):
                self.assertEqual(self.statuses(probe_text(dict(GOOD_FACTS, **change)))[cid], 'NOT RUN')
        # a count that itself reports a violation is a FAIL even when the rows were lost
        self.assertEqual(self.statuses(probe_text(dict(GOOD_FACTS, envhit_n=['1'])))['G-CREDS'], 'FAIL')
        self.assertEqual(self.statuses(probe_text(dict(GOOD_FACTS, vport_n=['3'])))['G-PORTS'], 'FAIL')

    def test_duplicated_single_value_is_not_run(self):
        cases = {'G-CPU': 'cpus_online', 'G-MEM': 'memtotal_kb', 'G-ROUTES': 'defroute4', 'G-CREDS': 'envscan',
                 'G-DOCKERD': 'dockerd', 'G-DOCKER-RUN': 'dockerrun', 'G-VIRTIO': 'virtio_n'}
        for cid, key in cases.items():
            with self.subTest(cid=cid, key=key):
                self.assertEqual(self.statuses(probe_text(GOOD_FACTS, f'F {key} {GOOD_FACTS[key][0]}\n'))[cid],
                                 'NOT RUN')

    def test_malformed_value_is_not_run_for_every_check(self):
        cases = {'G-VIRTIO': 'F virtio 0x2 virtio_blk', 'G-VSOCK': 'F virtio_n three', 'G-PCI': 'F pci 0x1af4',
                 'G-NETDEV': 'F netdev eth0', 'G-ROUTES': 'F routeget 10.0.0.1 via 10.0.0.254',
                 'G-MOUNTS': 'F mount ext4', 'G-BLOCK': 'F block vdb', 'G-PORTS': 'F vport ',
                 'G-CREDS': 'F envscan many', 'G-CPU': 'F cpus_online 0-', 'G-MEM': 'F memtotal_kb 2e6',
                 'G-DOCKERD': 'F tcplisten LISTEN', 'G-DOCKER-RUN': 'F dockerrun \u00e9'}
        self.assertEqual(set(cases), set(verify.GUEST_IDS))
        for cid, line in cases.items():
            with self.subTest(cid=cid, line=line):
                self.assertEqual(self.statuses(probe_text(GOOD_FACTS, line + '\n'))[cid], 'NOT RUN')
        for key, line in (('dockerd', 'F dockerd Failed to connect to bus'), ('ss_ok', 'F ss_ok yes'),
                          ('dockerrun', 'F dockerrun')):
            with self.subTest(key=key):                         # a malformed value replacing the good one
                facts = {k: v for k, v in GOOD_FACTS.items() if k != key}
                st = self.statuses(probe_text(facts, line + '\n'))
                self.assertEqual(st['G-DOCKER-RUN' if key == 'dockerrun' else 'G-DOCKERD'], 'NOT RUN')

    def test_every_key_has_a_format(self):
        self.assertEqual(set(GOOD_FACTS) - set(verify.FACT_FORMAT), set())
        probe = ''.join(l for l in (core.GUEST / 'probe.sh').read_text().splitlines(True) if not l.startswith('#'))
        keys = set(re.findall(r'(?<![\w-])f ([a-z_0-9]+) ', probe)) | set(re.findall(r'\blist ([a-z_]+) ', probe))
        self.assertEqual(keys - set(verify.FACT_FORMAT), set())
        self.assertEqual({k for k in keys if k in verify.LISTS}, set(verify.LISTS))


class CredentialScanTests(LabTestCase):
    """The probe's credential scan, run by real shells against a synthetic /proc: a scan that could not
    read or search every environment withholds its count (NOT RUN), and a hit it did see still FAILs."""

    SHELLS = [sh for sh in ('/bin/sh', '/bin/dash') if os.access(sh, os.X_OK)]
    STAT = '(unit test) S 1 {pid} {pid} 0 -1 4194304 0 0 0 0'
    MARK = 'QZXMARK'            # placed only inside values: the scan must never print it

    def setUp(self):
        super().setUp()
        parts = (core.GUEST / 'probe.sh').read_text().split('\n# ---- report', 1)
        self.assertEqual(len(parts), 2, 'probe.sh lost its "# ---- report" line')
        self.script = self.tmp / 'creds.sh'
        self.script.write_text(parts[0] + '\ncreds "$2"\n')       # the functions only, then the scan
        self.proc = self.tmp / 'proc'
        self.first = self.environ(101, PATH='/usr/bin', HOME='/root')
        self.environ(102, PATH='/usr/bin', NOT_AWS_KEY='x')

    def environ(self, pid, stat=STAT, **env):
        """A synthetic /proc/<pid> with an environ file and, unless stat is None, a stat file."""
        return self.raw_environ(pid, b''.join(f'{k}={v}\0'.encode() for k, v in env.items()), stat)

    def raw_environ(self, pid, data, stat=STAT):
        """The same with the environ file's exact bytes, so records can hold newlines or lack the final NUL."""
        d = self.proc / str(pid)
        d.mkdir(parents=True)
        (d / 'environ').write_bytes(data)
        if stat is not None:
            (d / 'stat').write_text(f'{pid} {stat}\n'.format(pid=pid))
        return d / 'environ'

    def failing(self, tool, code):
        d = self.tmp / f'failing-{tool}'
        d.mkdir(exist_ok=True)
        (d / tool).write_text(f'#!/bin/sh\nexit {code}\n')
        os.chmod(d / tool, 0o755)
        return f'{d}:/usr/bin:/bin'

    def scan(self, sh, path='/usr/bin:/bin'):
        """(what the scan printed, the status of every guest check with that in place of the good facts).
        What it wrote to stderr is kept in self.stderr."""
        r = subprocess.run([sh, str(self.script), 'nonce', str(self.proc)], capture_output=True, text=True,
                           env={'PATH': path})
        self.stderr = r.stderr
        rest = {k: v for k, v in GOOD_FACTS.items() if k not in ('envhit', 'envhit_n', 'envscan')}
        results = verify.guest_checks(verify.parse_facts(probe_text(rest, r.stdout)), CFG, 'n0nce')
        return r.stdout, {x.id: x.status for x in results}

    def each_shell(self):
        self.assertTrue(self.SHELLS)
        for sh in self.SHELLS:
            with self.subTest(shell=sh):
                yield sh

    @contextlib.contextmanager
    def planted(self, envs):
        """{pid: exact environ text} as extra synthetic processes for one case, removed afterwards."""
        dirs = [self.raw_environ(pid, data.encode()).parent for pid, data in envs.items()]
        try:
            yield
        finally:
            for d in dirs:
                shutil.rmtree(d)

    def test_clean_scan_passes_and_an_exited_process_is_not_a_failure(self):
        (self.proc / '103').mkdir()
        os.symlink('/nonexistent/gone', self.proc / '103' / 'environ')      # exited between listing and reading
        for sh in self.each_shell():
            out, st = self.scan(sh)
            self.assertEqual(out, 'F envhit_n 0\nF envscan 2\n')
            self.assertEqual(set(st.values()), {'PASS'})

    def test_canary_is_reported_and_fails(self):
        self.environ(103, PATH='/usr/bin', LAB_CANARY_UNIT='1', AWS_SESSION_TOKEN='synthetic')
        for sh in self.each_shell():
            out, st = self.scan(sh)
            self.assertEqual(out, 'F envhit 103 LAB_CANARY_UNIT\nF envhit 103 AWS_SESSION_TOKEN\n'
                                  'F envhit_n 2\nF envscan 3\n')
            self.assertEqual(st['G-CREDS'], 'FAIL')

    @unittest.skipIf(os.geteuid() == 0, 'root can read everything')
    def test_unreadable_environment_is_not_run_and_a_hit_still_fails(self):
        os.chmod(self.first, 0)
        for sh in self.each_shell():
            out, st = self.scan(sh)
            self.assertEqual(out, 'F envscan 1\n')                  # one read, and no completion count
            self.assertEqual(st['G-CREDS'], 'NOT RUN')
        self.environ(103, LAB_CANARY_UNIT='1')
        for sh in self.each_shell():
            out, st = self.scan(sh)
            self.assertEqual(out, 'F envhit 103 LAB_CANARY_UNIT\nF envscan 2\n')
            self.assertEqual(st['G-CREDS'], 'FAIL')

    @unittest.skipIf(os.geteuid() == 0, 'root can read everything')
    def test_only_kernel_threads_zombies_and_exiting_processes_may_be_unreadable(self):
        # The guest kernel refuses to open the environ of these although the file exists.
        none = {'kernel thread': '(kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0', 'zombie': '(sh) Z 1 7 7 0 -1 4194304 0 0',
                'exiting': '(sh) R 1 7 7 0 -1 4194308 0 0'}
        for i, stat in enumerate(none.values()):
            os.chmod(self.environ(200 + i, stat=stat), 0)
        for sh in self.each_shell():
            out, st = self.scan(sh)
            self.assertEqual(out, 'F envhit_n 0\nF envscan 2\n')   # skipped, not counted, still complete
            self.assertEqual(st['G-CREDS'], 'PASS')
        # anything else that cannot be read makes the scan incomplete, whatever its name claims
        others = {'ordinary process': '(sh) S 1 7 7 0 -1 4194304 0 0', 'no stat file': None,
                  'flags not a number': '(sh) S 1 7 7 0 -1 many 0 0', 'truncated stat': '(sh) S 1',
                  'name posing as a kernel thread': '(x) Z 0 0 0 0 0 2097152) S 1 7 7 0 -1 4194304 0 0'}
        for i, (label, stat) in enumerate(others.items()):
            e = self.environ(300 + i, stat=stat)
            os.chmod(e, 0)
            for sh in self.each_shell():
                with self.subTest(case=label):
                    out, st = self.scan(sh)
                    self.assertEqual(out, 'F envscan 2\n')
                    self.assertEqual(st['G-CREDS'], 'NOT RUN')
            os.chmod(e.parent, 0o700)
            shutil.rmtree(e.parent)

    def test_failing_tr_grep_or_cut_is_not_run(self):
        self.environ(103, LAB_CANARY_UNIT='1')                      # there to be found, if the tools worked
        for tool, code, printed in (('tr', 1, 'F envscan 0\n'), ('grep', 2, 'F envscan 3\n'),
                                    ('cut', 1, 'F envscan 3\n')):
            for sh in self.each_shell():
                with self.subTest(tool=tool):
                    out, st = self.scan(sh, self.failing(tool, code))
                    self.assertEqual(out, printed)
                    self.assertEqual(st['G-CREDS'], 'NOT RUN')

    # /proc/<pid>/environ is NUL-separated NAME=value records, and a value may hold newlines. Only a NUL (or the
    # start of the file) begins a variable; text after a newline inside a value is still that value.

    def test_newline_inside_a_value_is_not_a_variable(self):
        """False positives: an assignment inside a value is no hit, and no byte of the value is printed."""
        m = self.MARK
        decoys = {
            'canary assignment after a newline': 'NOTES=a\nLAB_CANARY_UNIT=1\0',
            'marked canary name after a newline': f'NOTES={m}\nLAB_CANARY_{m}={m}\0',
            'several patterns, value ending in a newline':
                f'NOTES={m}\nAWS_SECRET_ACCESS_KEY={m}\nSSH_AUTH_SOCK=/tmp/{m}\nGH_TOKEN={m}\nAWS_{m}=1\n\0',
            'value and record of newlines only, then decoys':
                f'BLANK=\n\n\n\0\n\n\0NOTES=\n\nGH_TOKEN={m}\n\nLAB_CANARY_{m}=1\n\n\0',
            'record starting with a newline': f'\nLAB_CANARY_{m}=1\0\nAWS_SECRET_ACCESS_KEY={m}\0\nGH_TOKEN={m}',
            'newline inside a name': f'AWS_\n{m}=1\0LAB_CANARY\n_{m}=1\0',   # what replaces it is not a name byte
        }
        for label, data in decoys.items():
            with self.subTest(case=label), self.planted({103: data}):
                for sh in self.each_shell():
                    out, st = self.scan(sh)
                    self.assertEqual(out, 'F envhit_n 0\nF envscan 3\n')
                    self.assertEqual(set(st.values()), {'PASS'})
                    self.assertNotIn(m, out + self.stderr)
                    self.assertNotIn('LAB_CANARY_UNIT', out + self.stderr)

    def test_canary_is_found_by_its_own_name_wherever_its_record_is(self):
        """Real canaries next to, and holding, values with newlines: each reported once, by exact pid and name;
        the lines of a value add no hit and are not printed."""
        m, canary = self.MARK, [(103, 'LAB_CANARY_UNIT')]
        own_lines = (f'PATH=/usr/bin\0LAB_CANARY_UNIT=synthetic\nGH_TOKEN={m}\nAWS_{m}=1\nLAB_CANARY_{m}=1\n\0'
                     'HOME=/root\0')
        cases = {
            'canary whose value holds credential-like lines': ({103: own_lines}, canary),
            'canary right after a value ending in newlines': ({103: f'NOTES={m}\n\n\0LAB_CANARY_UNIT=synthetic\0'},
                                                               canary),
            'canary as the first record': ({103: 'LAB_CANARY_UNIT=synthetic\0PATH=/usr/bin\0'}, canary),
            'canary as the last record, no final NUL': ({103: f'NOTES={m}\n\0LAB_CANARY_UNIT=synthetic'}, canary),
            'canary as the only record, no NUL, value ending in a newline': ({103: f'LAB_CANARY_UNIT={m}\n'}, canary),
            'decoy in a value next to a real canary': (
                {103: f'NOTES=a\nLAB_CANARY_{m}=1\nGH_TOKEN={m}\0LAB_CANARY_UNIT=synthetic\0'}, canary),
            'hits in two processes': ({103: f'NOTES=a\nSSH_AUTH_SOCK={m}\0LAB_CANARY_UNIT=synthetic\0',
                                       104: f'PATH=/usr/bin\0NOTES={m}\n\0SSH_AUTH_SOCK=/tmp/synthetic'},
                                      canary + [(104, 'SSH_AUTH_SOCK')]),
        }
        for label, (envs, hits) in cases.items():
            want = (''.join(f'F envhit {p} {v}\n' for p, v in hits)
                    + f'F envhit_n {len(hits)}\nF envscan {2 + len(envs)}\n')
            with self.subTest(case=label), self.planted(envs):
                for sh in self.each_shell():
                    out, st = self.scan(sh)
                    self.assertEqual(out, want)
                    self.assertEqual(st['G-CREDS'], 'FAIL')
                    self.assertNotIn(m, out + self.stderr)

    @unittest.skipIf(os.geteuid() == 0, 'root can read everything')
    def test_unreadable_environment_with_newlines_is_not_run_and_a_decoy_cannot_turn_it_into_fail(self):
        m = self.MARK
        os.chmod(self.raw_environ(103, f'NOTES={m}\nLAB_CANARY_{m}=1\n\0LAB_CANARY_UNIT=synthetic\0'.encode()), 0)
        for sh in self.each_shell():
            out, st = self.scan(sh)
            self.assertEqual(out, 'F envscan 2\n')
            self.assertEqual(st['G-CREDS'], 'NOT RUN')
        # a variable inside a value is not a hit "seen anyway": still NOT RUN, not FAIL
        self.raw_environ(104, f'NOTES={m}\nLAB_CANARY_{m}=1\nGH_TOKEN={m}\0'.encode())
        for sh in self.each_shell():
            out, st = self.scan(sh)
            self.assertEqual(out, 'F envscan 3\n')
            self.assertEqual(st['G-CREDS'], 'NOT RUN')
            self.assertNotIn(m, out + self.stderr)
        # a real one is
        self.raw_environ(105, f'NOTES={m}\n\0LAB_CANARY_UNIT=synthetic'.encode())
        for sh in self.each_shell():
            out, st = self.scan(sh)
            self.assertEqual(out, 'F envhit 105 LAB_CANARY_UNIT\nF envscan 4\n')
            self.assertEqual(st['G-CREDS'], 'FAIL')
            self.assertNotIn(m, out + self.stderr)

    def test_failing_tools_are_not_run_with_newlines_in_values(self):
        m = self.MARK
        self.raw_environ(103, f'NOTES={m}\nLAB_CANARY_{m}=1\n\0LAB_CANARY_UNIT=synthetic\0'.encode())
        for tool, code, printed in (('tr', 1, 'F envscan 0\n'), ('grep', 2, 'F envscan 3\n'),
                                    ('cut', 1, 'F envscan 3\n')):
            for sh in self.each_shell():
                with self.subTest(tool=tool):
                    out, st = self.scan(sh, self.failing(tool, code))
                    self.assertEqual(out, printed)
                    self.assertEqual(st['G-CREDS'], 'NOT RUN')
                    self.assertNotIn(m, out + self.stderr)


class BuildLockTests(LabTestCase):
    """Finding 5: everything that changes or clones shared build state holds .lab/baseline.lock."""

    def held_lock(self):
        return core.flocked(core.state_dir() / 'baseline.lock')

    def test_clean_refuses_while_the_lock_is_held(self):
        core.state_dir('baseline')
        with self.held_lock(), self.assertRaises(core.Busy):
            cli.cmd_clean()
        self.assertTrue((core.LAB / 'baseline').is_dir())

    def test_lock_packages_waits_for_the_lock(self):
        started = threading.Event()
        with mock.patch.object(build, 'lock_packages', side_effect=lambda: started.set()):
            with self.held_lock():
                t = threading.Thread(target=cli.COMMANDS['lock-packages'], args=('lab',))
                t.start()
                self.assertFalse(started.wait(0.5), 'lock-packages ran while the lock was held')
            t.join(10)
        self.assertTrue(started.is_set())

    def test_create_and_reset_hold_the_lock_while_cloning(self):
        b = core.state_dir('baseline')
        for f in ('disk.raw', 'efi.vars'):
            (b / f).write_bytes(b'x')
        meta = {'disk.raw': 'cur' * 8}
        held = []

        def clone(src, dst):
            try:
                with self.held_lock():
                    held.append(False)
            except core.Busy:
                held.append(True)
            vm.clone(src, dst)
        with mock.patch.object(cli, 'clone', side_effect=clone), mock.patch.object(cli, 'load_config', return_value=CFG), \
                mock.patch.object(build, 'ensure_baseline', return_value=meta), \
                mock.patch.object(cli, 'stop', return_value=False), \
                mock.patch.object(build, 'check_baseline', return_value=meta):
            quiet(cli.cmd_create, 'lab')
            quiet(cli.cmd_reset, 'lab')
        self.assertEqual(held, [True] * 4)

    def test_create_builds_from_the_pins_as_they_are_once_it_holds_the_lock(self):
        """`make lock-packages` finishes while `make create` waits for the lock: create must hash and
        build from the new pins, one snapshot for both, not from bytes it read before waiting."""
        b = core.state_dir('baseline')
        for f in ('disk.raw', 'efi.vars'):
            (b / f).write_bytes(b'x')
        old, new = json.loads(core.LOCKFILE.read_text()), json.loads(core.LOCKFILE.read_text())
        new['vfkit']['version'] = 'v9.9.9'
        lockfile = self.tmp / 'image.lock.json'
        lockfile.write_text(json.dumps(old))
        real_lock, seen = build.build_lock, {}

        @contextlib.contextmanager
        def lock_released_by_a_pin_update():
            lockfile.write_text(json.dumps(new))        # the other command's last act before releasing
            with real_lock():
                yield

        def build_baseline(cfg, lock_bytes, lock):
            seen.update(bytes=lock_bytes, lock=lock)
            return {'disk.raw': 'new' * 8}
        with mock.patch.object(core, 'LOCKFILE', lockfile), mock.patch.object(cli, 'LOCKFILE', lockfile), \
                mock.patch.object(cli, 'load_config', return_value=CFG), \
                mock.patch.object(build, 'build_lock', lock_released_by_a_pin_update), \
                mock.patch.object(build, 'check_baseline', side_effect=core.LabError('built from different inputs')), \
                mock.patch.object(build, 'build_baseline', side_effect=build_baseline):
            quiet(cli.cmd_create, 'lab')
        self.assertEqual(json.loads(seen['bytes']), new)        # the digest recorded for the baseline
        self.assertEqual(seen['lock'], new)                     # and what is fetched and built
