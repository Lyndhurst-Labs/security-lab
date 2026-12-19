"""End-to-end tests with real VMs (`make test-e2e`, several minutes).

Each test uses throwaway instances named selftest-*, which are always destroyed,
and only harmless synthetic sentinel files. Mis-configured VMs (positive controls)
are booted through the Python-only `_extra` hook of vm.launch, which the CLI,
environment and lab.json cannot reach. Nothing here touches the network: the NIC
control is attached to a unix datagram socket owned by the test that forwards
nothing."""
import io
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time
import unittest
import warnings
from contextlib import redirect_stdout
from unittest import mock

from labvm import build, cli, console, core, verify, vm

TEST_CFG = {'cpus': 2, 'memory_mib': 2048}


def quiet(fn, *a, **kw):
    buf = io.StringIO()
    with redirect_stdout(buf):
        result = fn(*a, **kw)
    return result, buf.getvalue()


def statuses(results):
    return {r.id: r.status for r in results}


def xpc_pid(name):
    pids = vm.xpc_pids(core.instance_dir(name) / 'disk.raw')
    assert len(pids) == 1, pids
    return pids[0]


def ps_field(pid, field):
    return core.run(['/bin/ps', '-o', f'{field}=', '-p', str(pid)]).stdout.strip()


def cpu_seconds(pid):
    parts = re.split('[-:]', ps_field(pid, 'time'))
    secs = 0.0
    for p, mult in zip(reversed(parts), (1, 60, 3600, 86400)):
        secs += float(p) * mult
    return secs


class E2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        warnings.simplefilter('ignore', ResourceWarning)   # detached vfkit Popen objects
        real = core.load_config()
        cls.cfg = dict(TEST_CFG, disk_gib=real['disk_gib'])   # the baseline is built for this disk size
        with build.build_lock():
            build.ensure_baseline(real, core.LOCKFILE.read_bytes())
        cls.cfg_dir = core.state_dir('selftest-config')
        cls.cfg_path = cls.cfg_dir / 'lab.json'
        cls.cfg_path.write_text(json.dumps(cls.cfg))
        cls.patch = mock.patch.object(core, 'CONFIG', cls.cfg_path)
        cls.patch.start()

    @classmethod
    def tearDownClass(cls):
        cls.patch.stop()
        shutil.rmtree(cls.cfg_dir)

    def instance(self, tag):
        name = f'selftest-{tag}-{secrets.token_hex(2)}'
        self.addCleanup(lambda: quiet(cli.cmd_destroy, name))
        self.assertEqual(quiet(cli.cmd_create, name)[0], 0)
        return name

    def gsh(self, name, cmd, timeout=60):
        """Run a guest command; the output is guest-controlled, so it is made safe line by line
        before any assertion diff or print can show it."""
        rc, out = console.run_cmd(name, vm.running(name)['pty'], cmd, timeout)
        return rc, '\n'.join(core.safe_text(line, 2000) for line in out.split('\n'))

    def boot(self, name, extra=()):
        rec = vm.launch(name, self.cfg, core.load_lock(), extra)
        self.assertTrue(console.wait_ready(name, rec['pty']), 'guest did not come up')
        return rec

    def verify(self, name):
        (code, results), out = quiet(verify.verify, name)
        print(out)
        return code, statuses(results)

    # ------------------------------------------------------------------------------
    def test_lifecycle_reset_destroy_and_bystanders(self):
        name, bystander = self.instance('life'), self.instance('bystander')
        unrelated = core.state_dir() / f'selftest-unrelated-{secrets.token_hex(3)}.txt'
        unrelated.write_text('unrelated synthetic file\n')
        self.addCleanup(unrelated.unlink)
        bdir = core.instance_dir(bystander)
        before = {f: (os.stat(bdir / f).st_mtime_ns, os.stat(bdir / f).st_size, core.sparse_digest(bdir / f))
                  for f in ('disk.raw', 'efi.vars')}
        meta = build.check_baseline(core.load_config(), core.LOCKFILE.read_bytes())

        t0 = time.time()
        code, out = quiet(cli.cmd_start, name)
        print(out, f'start took {time.time() - t0:.1f}s')
        self.assertEqual(code, 0, out)
        self.assertIn('ISOLATION VERIFIED', out)
        code, st = self.verify(name)
        self.assertEqual(code, 0)
        self.assertEqual(set(st.values()), {'PASS'})

        # console busy -> guest checks NOT RUN, nonzero exit, never PASS
        with console.console_lock(name):
            code, st = self.verify(name)
        self.assertEqual(code, 2)
        self.assertTrue(all(st[c] == 'NOT RUN' for c in verify.GUEST_IDS))

        tag = secrets.token_hex(4)
        rc, _ = self.gsh(name, f'echo {tag} > /root/sentinel-{tag} && '
                               f'docker tag lab/busybox:local lab/sentinel:{tag} && sync')
        self.assertEqual(rc, 0)
        self.assertEqual(self.gsh(name, f'cat /root/sentinel-{tag}')[1].strip(), tag)

        t0 = time.time()
        code, out = quiet(cli.cmd_reset, name)
        print(out, f'reset (incl. restart + verify) took {time.time() - t0:.1f}s')
        self.assertEqual(code, 0, out)
        self.assertIsNotNone(vm.running(name), 'reset must leave a running VM running')
        rc, _ = self.gsh(name, f'test ! -e /root/sentinel-{tag}')
        self.assertEqual(rc, 0, 'sentinel file survived reset')
        rc, out = self.gsh(name, f'docker image inspect lab/sentinel:{tag} >/dev/null 2>&1; echo $?')
        self.assertEqual(out.strip(), '1', 'docker tag survived reset')
        self.assertEqual(build.check_baseline(core.load_config(), core.LOCKFILE.read_bytes())['disk.raw'],
                         meta['disk.raw'])

        quiet(cli.cmd_stop, name)
        self.assertIsNone(vm.running(name))
        self.assertEqual(quiet(cli.cmd_reset, name)[0], 0)
        self.assertIsNone(vm.running(name), 'reset must leave a stopped VM stopped')
        self.assertEqual(quiet(cli.cmd_destroy, name)[0], 0)
        self.assertFalse(core.instance_dir(name).exists())
        after = {f: (os.stat(bdir / f).st_mtime_ns, os.stat(bdir / f).st_size, core.sparse_digest(bdir / f))
                 for f in ('disk.raw', 'efi.vars')}
        self.assertEqual(before, after, 'bystander instance changed')
        self.assertEqual(unrelated.read_text(), 'unrelated synthetic file\n')

    # ------------------------------------------------------------------------------
    def test_positive_controls_detect_violations(self):
        name = self.instance('pc')
        d = core.instance_dir(name)
        share = d / 'share'
        share.mkdir()
        sentinel = f'synthetic-share-sentinel-{secrets.token_hex(4)}'
        (share / 'sentinel.txt').write_text(sentinel + '\n')
        extra_disk = d / 'extra.raw'
        with open(extra_disk, 'wb') as f:
            f.truncate(64 << 20)
        sock_path = str(d / 'n.sock')
        dead_end = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)   # receives, never forwards
        dead_end.bind(sock_path)
        dead_end.setblocking(False)
        self.addCleanup(dead_end.close)

        controls = {
            'nic': (['--device', f'virtio-net,unixSocketPath={sock_path}'],
                    {'H-DEVICES', 'H-ARGV', 'H-SOCKETS', 'G-VIRTIO', 'G-NETDEV', 'G-PCI'}, None),
            'virtio-fs': (['--device', f'virtio-fs,sharedDir={share},mountTag=labtest'],
                          {'H-DEVICES', 'H-ARGV', 'G-VIRTIO', 'G-MOUNTS'},
                          ('mkdir -p /mnt/t && mount -t virtiofs labtest /mnt/t && cat /mnt/t/sentinel.txt', sentinel)),
            'vsock': (['--device', f'virtio-vsock,port=1025,socketURL={d / "v.sock"},connect'],
                      {'H-DEVICES', 'H-ARGV', 'H-SOCKETS', 'G-VIRTIO', 'G-VSOCK'}, None),
            'extra-disk': (['--device', f'virtio-blk,path={extra_disk}'],
                           {'H-DEVICES', 'H-ARGV', 'H-FILES', 'G-VIRTIO', 'G-BLOCK', 'G-PCI'}, None),
        }
        for label, (extra, must_fail, action) in controls.items():
            with self.subTest(control=label):
                self.boot(name, extra)
                try:
                    if action:
                        rc, out = self.gsh(name, action[0])
                        self.assertEqual((rc, out.strip()), (0, action[1]), 'guest could not use the share')
                    code, st = self.verify(name)
                    self.assertEqual(code, 1)
                    failed = {c for c, s in st.items() if s == 'FAIL'}
                    self.assertTrue(must_fail <= failed, f'{label}: expected {must_fail} to FAIL, got {failed}')
                    self.assertTrue(any(c.startswith('H-') for c in failed) and any(c.startswith('G-') for c in failed))
                    if label == 'nic':
                        n = 0
                        while True:
                            try:
                                dead_end.recv(65536)
                                n += 1
                            except BlockingIOError:
                                break
                        print(f'nic control: guest sent {n} frames into the dead-end socket (discarded)')
                finally:
                    quiet(vm.stop, name)

        # the normal start path refuses to leave a mis-configured VM running
        code, out = quiet(cli.cmd_start, name, _extra=controls['extra-disk'][0])
        print(out)
        self.assertNotEqual(code, 0)
        self.assertIsNone(vm.running(name))

    # ------------------------------------------------------------------------------
    def cli_proc(self, *args, stdout=None):
        log = open(core.state_dir() / f'selftest-cli-{secrets.token_hex(3)}.log', 'w+')
        self.addCleanup(lambda: (log.close(), os.unlink(log.name)))
        return subprocess.Popen(['/usr/bin/python3', '-I', 'bin/lab', *args], cwd=str(core.ROOT),
                                stdout=log if stdout is None else stdout, stderr=log if stdout is not None else
                                subprocess.STDOUT, stdin=subprocess.DEVNULL), log

    def wait_for(self, cond, timeout=30):
        end = time.time() + timeout
        while time.time() < end:
            value = cond()
            if value:
                return value
            time.sleep(0.2)
        self.fail('condition not reached')

    def assert_nothing_holds(self, name):
        self.assertEqual(vm.vm_procs(name), [])
        self.wait_for(lambda: not vm.xpc_pids(core.instance_dir(name) / 'disk.raw'), 15)
        self.assertIsNone(vm.running(name))

    def test_interrupts_orphans_and_pin_bump(self):
        name = self.instance('intr')
        # SIGINT / SIGTERM / SIGHUP to the CLI (Ctrl-C, kill, terminal closed) while start waits for the guest
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=sig):
                proc, log = self.cli_proc('start', name)
                self.wait_for(lambda: vm.vm_procs(name))
                time.sleep(1)
                proc.send_signal(sig)
                self.assertEqual(proc.wait(60), 128 + sig)
                self.assert_nothing_holds(name)
        # stdout is a pipe whose reader has gone (`make start | head -1` after head exits): the first
        # flush after the launch fails, and the VM must still be stopped
        r, w = os.pipe()
        os.close(r)
        try:
            proc, log = self.cli_proc('start', name, stdout=w)
        finally:
            os.close(w)
        self.assertNotEqual(proc.wait(120), 0)
        log.seek(0)
        print('start with a closed stdout:', core.safe_text(log.read(), 600))
        self.assert_nothing_holds(name)
        # the same during the restart inside `reset`
        self.assertEqual(quiet(cli.cmd_start, name)[0], 0)
        old = vm.running(name)['pid']
        proc, log = self.cli_proc('reset', name)
        self.wait_for(lambda: [p for p in vm.vm_procs(name) if p['pid'] != old], 60)
        time.sleep(1)
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(60), 143)
        self.assert_nothing_holds(name)

        # the CLI itself SIGKILLed: no cleanup can run; status must not claim "stopped"
        lock, cfg = core.load_lock(), core.load_config()
        orphans = [lambda: vm.spawn(vm.render_argv(name, cfg, lock), core.instance_dir(name),
                                    core.instance_dir(name) / 'vfkit.log')]      # killed before vm.json
        for make_orphan in orphans + ['sigkill']:
            with self.subTest(orphan=make_orphan):
                if make_orphan == 'sigkill':
                    proc, log = self.cli_proc('start', name)
                    self.wait_for(lambda: vm.vm_procs(name))
                    time.sleep(1)
                    proc.kill()
                    proc.wait()
                else:
                    make_orphan()
                    self.wait_for(lambda: vm.vm_procs(name))
                code, out = quiet(cli.cmd_status, name)
                print(out)
                self.assertNotIn(f'{name}: stopped', out)
                if make_orphan != 'sigkill':          # a SIGKILLed start may or may not have recorded vm.json
                    self.assertEqual(code, 1)
                    self.assertIn('NOT STOPPED', out)
                    with self.assertRaises(core.LabError):
                        quiet(cli.cmd_start, name)
                self.assertEqual(quiet(cli.cmd_stop, name)[0], 0)
                self.assert_nothing_holds(name)
                self.assertIn(f'{name}: stopped', quiet(cli.cmd_status, name)[1])

        # bumping the vfkit pin while a VM runs must not hide it; H-BINARY must then FAIL
        self.assertEqual(quiet(cli.cmd_start, name)[0], 0)
        bumped = json.loads(json.dumps(lock))
        bumped['vfkit']['version'] = 'v9.9.9'
        with mock.patch.object(vm, 'load_lock', return_value=bumped), \
                mock.patch.object(verify, 'load_lock', return_value=bumped):
            self.assertIsNotNone(vm.running(name), 'VM became invisible after a pin bump')
            code, st = self.verify(name)
            self.assertEqual((code, st['H-BINARY']), (1, 'FAIL'))
            quiet(cli.cmd_stop, name)
            self.assert_nothing_holds(name)

    # ------------------------------------------------------------------------------
    def test_env_limits_and_drift(self):
        name = self.instance('env')
        canary_name, canary = f'LAB_CANARY_{secrets.token_hex(3).upper()}', f'canary-{secrets.token_hex(6)}'
        env = {canary_name: canary, 'SSH_AUTH_SOCK': '/tmp/selftest-fake-agent.sock', 'AWS_SECRET_ACCESS_KEY': canary}
        with mock.patch.dict(os.environ, env):
            control = subprocess.Popen(['/usr/bin/python3', '-c', 'import time; time.sleep(30)'])
            try:
                time.sleep(0.5)
                seen = core.identity(control.pid)['env']
                self.assertTrue(any(e.startswith(canary_name + '=') for e in seen), 'control: detection broken')
            finally:
                control.kill()
                control.wait()
            code, out = quiet(cli.cmd_start, name)
        print(out)
        self.assertEqual(code, 0, out)
        rec = vm.running(name)
        self.assertFalse([e for e in rec['env'] if canary in e or 'SSH_AUTH_SOCK' in e or 'AWS_' in e], rec['env'])
        grep = f'grep -l {canary} /proc/[0-9]*/environ /proc/cmdline 2>/dev/null | wc -l'
        self.assertEqual(self.gsh(name, grep)[1].strip(), '0')
        # guest-side control: a planted variable must be detected
        self.gsh(name, f'{canary_name}={canary} setsid sleep 600 >/dev/null 2>&1 < /dev/null &')
        self.assertNotEqual(self.gsh(name, grep)[1].strip(), '0')
        code, st = self.verify(name)
        self.assertEqual((code, st['G-CREDS']), (1, 'FAIL'))
        self.gsh(name, 'pkill -f "sleep 600"; sleep 1')
        self.assertEqual(self.verify(name)[0], 0)
        # guest-side false-positive control, self-contained: ONE variable
        # whose value holds a newline and then a canary-like assignment. The naive tr '\0' '\n' | grep view of that
        # process sees a canary, so the fixture is really there; the probe must not, and verify must pass.
        decoy = f'LAB_CANARY_{secrets.token_hex(3).upper()}'
        self.gsh(name, f"SELFTEST_NOTES=\"$(printf 'synthetic\\n{decoy}=1')\" setsid sleep 700 "
                       '>/dev/null 2>&1 < /dev/null &')
        naive = f"tr '\\0' '\\n' < /proc/$(pgrep -n -f 'sleep 700')/environ | grep -c '^{decoy}='"
        self.assertEqual(self.gsh(name, naive)[1].strip(), '1', 'control: the decoy was not planted')
        code, st = self.verify(name)
        self.assertEqual((code, st['G-CREDS']), (0, 'PASS'))
        self.gsh(name, 'pkill -f "sleep 700"; sleep 1')

        # disk: writes past the end fail and the host file does not grow
        disk = core.instance_dir(name) / 'disk.raw'
        size = disk.stat().st_size
        rc, out = self.gsh(name, 'dd if=/dev/zero of=/dev/vda bs=512 seek=$(cat /sys/block/vda/size) count=1 '
                                 'oflag=direct 2>&1; echo rc=$?')
        print('dd past end of disk:', out.strip())
        self.assertNotIn('rc=0', out)
        self.assertEqual(disk.stat().st_size, size)

        # CPU: burn more threads than vCPUs; host-measured usage stays within the limit
        xpc = xpc_pid(name)
        threads = self.cfg['cpus'] * 3
        self.gsh(name, f'for i in $(seq {threads}); do timeout 20 sh -c "while :; do :; done" & done')
        time.sleep(2)
        c0, t0 = cpu_seconds(xpc), time.time()
        time.sleep(10)
        cores = (cpu_seconds(xpc) - c0) / (time.time() - t0)
        print(f'cpu burn with {threads} guest threads: host measured {cores:.2f} cores (limit {self.cfg["cpus"]})')
        self.assertLessEqual(cores, self.cfg['cpus'] + 0.35)
        self.assertGreater(cores, self.cfg['cpus'] * 0.6, 'burn did not register; measurement suspect')
        self.gsh(name, 'pkill -f "while :" ; true')

        # memory: guest tries to allocate far beyond its RAM; host RSS stays bounded
        peak, stop = [0], threading.Event()

        def sample():
            while not stop.is_set():
                rss = ps_field(xpc, 'rss')
                peak[0] = max(peak[0], int(rss or 0))
                time.sleep(0.2)
        t = threading.Thread(target=sample)
        t.start()
        try:
            rc, out = self.gsh(name, 'python3 -c "a=[]\nwhile True: a.append(bytearray(64 << 20))" 2>&1 | tail -n 1;'
                                     ' dmesg | grep -ci "out of memory"', 180)
        finally:
            stop.set()
            t.join()
        limit_kb = self.cfg['memory_mib'] * 1024
        print(f'memory hog: guest said {out.strip()!r}; host peak RSS {peak[0]} kB (limit {limit_kb} kB)')
        self.assertGreaterEqual(int(out.split()[-1]), 1, 'guest OOM killer did not fire')
        self.assertLessEqual(peak[0], limit_kb + 512 * 1024)

        # drift: changing lab.json while running makes verify fail
        for change in ({'cpus': 1}, {'memory_mib': 3072}):
            with self.subTest(drift=change):
                self.cfg_path.write_text(json.dumps(dict(self.cfg, **change)))
                try:
                    code, st = self.verify(name)
                finally:
                    self.cfg_path.write_text(json.dumps(self.cfg))
                self.assertEqual(code, 1)
                self.assertEqual((st['H-ARGV'], st['H-LIMITS']), ('FAIL', 'FAIL'))
        self.assertEqual(self.verify(name)[0], 0)


if __name__ == '__main__':
    unittest.main()
