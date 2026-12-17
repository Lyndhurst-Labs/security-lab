"""Rendering, launching, identifying and stopping the vfkit process of one instance."""
import os
import platform
import re
import signal
import subprocess
import time
from pathlib import Path

from .core import (LAUNCH_ENV, XPC_EXE, LabError, exe_path, file_hash, identity, instance_dir, load_lock,
                   no_symlink, read_json, run, state_dir, uninterruptible, user_pids, write_json)

PTY_RE = re.compile(r'pty path: (/dev/ttys[0-9]{3,4})\b')
VFKIT_NAME = re.compile(r'vfkit-v[0-9][0-9.]*')


def vfkit_path(lock=None):
    lock = lock or load_lock()
    return state_dir('downloads') / f"vfkit-{lock['vfkit']['version']}"


def check_vfkit(path, lock):
    """Pinned hash and Developer ID signature of the given team; raises on mismatch."""
    v = lock['vfkit']
    if not path.is_file():
        raise LabError(f'{path.name} missing (run: make create)')
    got = file_hash(path)
    if got != v['sha256']:
        raise LabError(f'{path.name}: sha256 {got} != pinned {v["sha256"]}')
    req = f'anchor apple generic and certificate leaf[subject.OU] = "{v["team_id"]}"'
    r = run(['/usr/bin/codesign', '--verify', '--strict', f'-R={req}', str(path)])
    if r.returncode != 0:
        raise LabError(f'{path.name}: code signature check failed: {r.stderr.strip()}')
    return f'sha256 {got[:16]}... signed by team {v["team_id"]}'


def check_host():
    mac = platform.mac_ver()[0]
    if platform.machine() != 'arm64' or not mac or int(mac.split('.')[0]) < 13:
        raise LabError(f'needs macOS >= 13 on Apple Silicon (found {mac or "?"} {platform.machine()})')


def render_argv(name, cfg, lock=None, extra=()):
    """The exact vfkit command line for an instance. `extra` is a test-only hook."""
    d = instance_dir(name)
    if ',' in str(d):
        raise LabError(f'path {d} contains a comma, which vfkit option parsing cannot express')
    return [str(vfkit_path(lock)), '--cpus', str(cfg['cpus']), '--memory', str(cfg['memory_mib']),
            '--bootloader', f'efi,variable-store={d / "efi.vars"}',
            '--device', f'virtio-blk,path={d / "disk.raw"}',
            '--device', 'virtio-serial,pty', '--device', 'virtio-rng', *extra]


def parse_argv(argv):
    """Split a vfkit argv into options and devices; unknown arguments are reported."""
    opts, devices, unknown, i = {}, [], [], 1
    while i < len(argv):
        a = argv[i]
        if a == '--device' and i + 1 < len(argv):
            devices.append(argv[i + 1])
        elif a in ('--cpus', '--memory', '--bootloader') and i + 1 < len(argv) and a not in opts:
            opts[a] = argv[i + 1]
        else:
            unknown.append(a)
            i -= 1
        i += 2
    return opts, devices, unknown


def spawn(argv, cwd, log):
    """Start vfkit detached, with an explicit minimal environment and no inherited fds."""
    fd = os.open(no_symlink(log), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        return subprocess.Popen(argv, env=dict(LAUNCH_ENV), stdin=subprocess.DEVNULL, stdout=fd,
                                stderr=subprocess.STDOUT, close_fds=True, start_new_session=True,
                                cwd=str(cwd))
    finally:
        os.close(fd)


def launch(name, cfg, lock, _extra=()):
    """Boot the instance and record its identity. Callers verify isolation afterwards."""
    d = instance_dir(name, must_exist=True)
    argv = render_argv(name, cfg, lock, _extra)
    proc = spawn(argv, d, d / 'vfkit.log')
    try:
        deadline = time.time() + 15
        while True:
            m = PTY_RE.search((d / 'vfkit.log').read_text(errors='replace'))
            if m or proc.poll() is not None or time.time() > deadline:
                break
            time.sleep(0.1)
        ident = identity(proc.pid)
        if not m or not ident:
            tail = (d / 'vfkit.log').read_text(errors='replace')[-800:]
            raise LabError(f'vfkit did not come up:\n{tail}')
        rec = {k: ident[k] for k in ('pid', 'exe', 'argv', 'start')}
        rec['pty'] = m.group(1)
        write_json(d / 'vm.json', rec)
        return rec
    except BaseException:
        with uninterruptible():     # never leave an unrecorded vfkit behind
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        raise


def is_lab_vfkit(exe):
    """True if exe is a vfkit this lab downloaded: .lab/downloads/vfkit-v<version>, any pin."""
    p = Path(exe or '/')
    return p.parent == state_dir('downloads').resolve() and VFKIT_NAME.fullmatch(p.name) is not None


def disk_device(name):
    return f'virtio-blk,path={instance_dir(name) / "disk.raw"}'


def vm_procs(name):
    """Every live vfkit process provably serving this instance, recorded or not (e.g. the CLI
    was killed between spawn and writing vm.json): a lab vfkit whose argv has this disk."""
    out = []
    for pid in user_pids():
        if is_lab_vfkit(exe_path(pid)):
            ident = identity(pid)
            if ident and is_lab_vfkit(ident['exe']) and disk_device(name) in parse_argv(ident['argv'])[1]:
                out.append(ident)
    return out


def running(name):
    """The recorded vfkit process if (and only if) it is provably ours, else None.

    A pid is trusted only if its executable is a lab-downloaded vfkit (any pinned
    version, so bumping the pin cannot hide a running VM; H-BINARY still checks the
    pin), its exe, argv and start time equal what we recorded, and that argv
    contains this instance's disk device."""
    rec = read_json(instance_dir(name) / 'vm.json')
    if not isinstance(rec, dict):
        return None
    ident = identity(rec.get('pid'))
    if (ident and is_lab_vfkit(ident['exe']) and ident['exe'] == rec.get('exe')
            and ident['argv'] == rec.get('argv') and ident['start'] == rec.get('start')
            and isinstance(rec.get('pty'), str) and disk_device(name) in parse_argv(ident['argv'])[1]):
        return dict(rec, env=ident['env'])
    return None


def xpc_pids(disk):
    """The Virtualization.framework XPC process(es) that hold this instance's disk open."""
    r = run(['/usr/sbin/lsof', '-n', '-w', '-t', '--', str(disk)])
    return sorted(int(p) for p in r.stdout.split() if (identity(int(p)) or {}).get('exe') == XPC_EXE)


def stop(name, timeout=20):
    """Stop every vfkit provably serving this instance (recorded or orphaned)."""
    d = instance_dir(name, must_exist=True)
    found = vm_procs(name)
    for sig, wait in ((signal.SIGTERM, timeout), (signal.SIGKILL, 10)):
        for p in vm_procs(name):      # identity re-proven right before every signal
            os.kill(p['pid'], sig)
        end = time.time() + wait
        while vm_procs(name) and time.time() < end:
            time.sleep(0.3)
        if not vm_procs(name):
            break
    if vm_procs(name):
        raise LabError(f'{name}: vfkit {[p["pid"] for p in found]} did not exit')
    end = time.time() + 15          # the VM itself lives in an XPC process; wait for it too
    while xpc_pids(d / 'disk.raw'):
        if time.time() > end:
            raise LabError(f'{name}: a Virtualization XPC process still holds the disk')
        time.sleep(0.2)
    vmj = d / 'vm.json'
    if vmj.exists() or vmj.is_symlink():
        no_symlink(vmj).unlink()
    return bool(found)


def wait_exit(proc, timeout):
    """Wait for a vfkit child; on timeout or any interruption, kill it before returning."""
    try:
        return proc.wait(timeout)
    except BaseException as e:
        with uninterruptible():
            proc.kill()
            proc.wait()
        if isinstance(e, subprocess.TimeoutExpired):
            raise LabError(f'vfkit did not finish within {timeout}s')
        raise


def disk_ok(path, size):
    """Raw GPT disk of exactly `size` bytes; returns evidence string or raises."""
    p = no_symlink(path)
    st = p.stat()
    if not p.is_file() or st.st_size != size:
        raise LabError(f'{p.name}: size {st.st_size} != configured {size}')
    with open(p, 'rb') as f:
        head = f.read(1024)
    if head[512:520] != b'EFI PART' or head[:4] == b'QFI\xfb':
        raise LabError(f'{p.name}: not a raw GPT disk image')
    return f'raw GPT image, {size} bytes, allocated {st.st_blocks * 512 >> 20} MiB'


def clone(src, dst):
    dst = Path(dst)
    if dst.exists() or dst.is_symlink():
        no_symlink(dst).unlink()
    r = run(['/bin/cp', '-c', str(no_symlink(src)), str(dst)])
    if r.returncode != 0:
        raise LabError(f'APFS clone failed ({r.stderr.strip()}); .lab must be on APFS')
    os.chmod(dst, 0o600)
