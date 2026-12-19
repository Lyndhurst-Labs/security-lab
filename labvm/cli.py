"""Command line: create start stop status shell verify reset destroy clean."""
import argparse
import os
import shutil
import sys
import time

from . import build, console, verify as verify_mod
from .core import (LOCKFILE, LabError, Terminated, flocked, fsync_dir, handle_signals, instance_dir, instances,
                   load_config, load_lock, no_symlink, read_json, state_dir, uninterruptible)
from .vm import (CHILDREN, check_host, check_vfkit, clone, disk_ok, launch, parse_argv, reap, running, stop,
                 vfkit_path, vm_procs, xpc_pids)

IMAGE_FILES = ('disk.raw', 'efi.vars')
RESET_MARK = 'reset.incomplete'     # present from the start of a reset until it has fully committed
UNVERIFIED = set()                  # instances this process launched whose verification has not succeeded


def unrecorded(name):
    """Evidence that a VM holds this instance although no recorded vfkit is running."""
    procs = [p['pid'] for p in vm_procs(name)]
    xpcs = xpc_pids(instance_dir(name) / 'disk.raw')
    if procs:
        return f'unrecorded vfkit pid {procs} is running this instance (run: make stop NAME={name})'
    if xpcs:
        return f'Virtualization XPC pid {xpcs} still holds the disk (run: make stop NAME={name})'
    return None


def write_stderr_unbuffered(text):
    """Best effort: write straight to stderr's file descriptor, leaving nothing in a Python buffer. Text
    left there would be flushed again when the interpreter exits, and a failure then (the reader has
    gone) turns the exit status into 120. Without a descriptor (stderr None because fd 2 was closed at
    startup, so fd 2 may now be another file of this process) nothing is written. Never raises OSError."""
    try:
        fd = sys.stderr.fileno()
    except (AttributeError, OSError, ValueError):
        return
    data = text.encode('utf-8', 'replace')
    try:
        while data:
            n = os.write(fd, data)
            if n <= 0:              # nothing accepted: give up rather than spin
                return
            data = data[n:]         # a short write: send the rest
    except OSError:
        pass


def note_not_verified(name):
    """Start found a VM, did not stop it, and could not verify it. Say only that: the VM may have gone
    meanwhile. A failed write is dropped, so the note cannot hide an error or change the exit code."""
    try:
        sys.stdout.flush()          # verify's lines first; if this fails they stay buffered, as they would have
    except (AttributeError, OSError, ValueError):
        pass
    write_stderr_unbuffered(f'{name}: NOT verified: this command did not start the VM it found, so it did not '
                            f'stop it; the VM may still be running (see: make status NAME={name}; to stop it: '
                            f'make stop NAME={name})\n')


def op_lock(name):
    """Serialises lifecycle operations on one instance (waits for the holder)."""
    return flocked(instance_dir(name, must_exist=True) / 'op.lock', wait=True)


def reset_incomplete(d):
    return os.path.lexists(d / RESET_MARK)


def cmd_create(name):
    d = instance_dir(name)
    t0 = time.time()
    with build.build_lock():        # one build at a time, and the baseline stays put while it is cloned
        # Read only now: a pin update may have rewritten the lock file while this command waited.
        cfg, lock_bytes = load_config(), LOCKFILE.read_bytes()
        meta = build.ensure_baseline(cfg, lock_bytes)
        if d.exists():
            print(f'{name}: already exists (unchanged); use `make reset` for a fresh disk')
            return 0
        tmp = state_dir('instances') / f'.{name}.creating'      # appears under its name only when complete
        if os.path.lexists(tmp):    # left by an interrupted create
            shutil.rmtree(no_symlink(tmp))
        tmp.mkdir(mode=0o700)
        for f in IMAGE_FILES:
            clone(state_dir('baseline') / f, tmp / f)
        build.record_origin(tmp, meta)
        tmp.rename(d)
    print(f'{name}: created from baseline {meta["disk.raw"][:16]}... in {time.time() - t0:.1f}s')
    return 0


def cmd_start(name, _extra=()):
    """Preflight everything checkable, boot, then refuse to leave the VM up unverified."""
    cfg, lock = load_config(), load_lock()
    d = instance_dir(name, must_exist=True)
    with op_lock(name):
        if running(name):
            code = None
            try:
                print(f'{name}: already running (not started by this command); verifying it, leaving it up')
                code, _ = verify_mod.verify(name)
            finally:                    # a non-zero code or any exception: this VM is not stopped here
                if code != 0:
                    note_not_verified(name)
            return code
        why = unrecorded(name)
        if why:
            raise LabError(f'{name}: refusing to start: {why}')
        check_host()
        print(f'{name}: vfkit {check_vfkit(vfkit_path(lock), lock)}')
        meta = build.check_baseline(cfg, LOCKFILE.read_bytes())
        if reset_incomplete(d):
            raise LabError(f'{name}: its last reset did not finish, so its disk and EFI variables may not '
                           f'belong together; run: make reset NAME={name}')
        origin, current = build.instance_origin(name, meta)
        if not current:
            raise LabError(f'{name}: its disk was cloned from baseline {str(origin)[:16]}..., not the current '
                           f'baseline {meta["disk.raw"][:16]}...; run: make reset NAME={name}')
        disk_ok(d / 'disk.raw', cfg['disk_gib'] << 30)
        no_symlink(d / 'efi.vars').stat()
        t0 = time.time()
        # From before the launch until verification has succeeded, every way out (an error, a failed
        # print, a signal) stops the VM. main() stops it too if this cleanup is itself interrupted.
        verified = False
        UNVERIFIED.add(name)
        try:
            rec = launch(name, cfg, lock, _extra)
            print(f'{name}: vfkit pid {rec["pid"]}, console {rec["pty"]}; waiting for guest...', flush=True)
            if not console.wait_ready(name, rec['pty']):
                raise LabError(f'{name}: guest shell did not answer')
            print(f'{name}: guest up after {time.time() - t0:.1f}s; verifying isolation')
            code, _ = verify_mod.verify(name)
            verified = code == 0
        finally:
            if not verified:
                with uninterruptible():
                    stop(name)
            UNVERIFIED.discard(name)
        if code != 0:
            sys.stdout.flush()
            print(f'{name}: VM stopped because isolation could not be verified', file=sys.stderr)
            return code
        print(f'{name}: running and verified ({time.time() - t0:.1f}s)')
        return 0


def cmd_stop(name):
    instance_dir(name, must_exist=True)
    with op_lock(name):
        print(f'{name}: stopped' if stop(name) else f'{name}: not running')
    return 0


def cmd_reset(name):
    cfg = load_config()
    d = instance_dir(name, must_exist=True)
    t0 = time.time()
    with op_lock(name):
        was_running = stop(name)
        with build.build_lock():    # the baseline stays put while it is cloned
            meta = build.check_baseline(cfg, LOCKFILE.read_bytes())
            # The mark makes an interrupted reset visible: `start` refuses the instance until a reset
            # completes. Both clones are staged before either file is replaced.
            fd = os.open(no_symlink(d / RESET_MARK), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            os.fsync(fd)
            os.close(fd)
            fsync_dir(d)
            for f in IMAGE_FILES:
                clone(state_dir('baseline') / f, d / f'{f}.new')
            for f in IMAGE_FILES:
                no_symlink(d / f'{f}.new').rename(no_symlink(d / f))
            build.record_origin(d, meta)
            fsync_dir(d)
            os.unlink(d / RESET_MARK)
            fsync_dir(d)
    print(f'{name}: reset to baseline {meta["disk.raw"][:16]}... in {time.time() - t0:.1f}s')
    return cmd_start(name) if was_running else 0


def cmd_destroy(name):
    d = instance_dir(name)
    if not d.exists():
        print(f'{name}: does not exist')
        return 0
    with op_lock(name):
        stop(name)
        if running(name):
            raise LabError(f'{name}: still running; not destroying')
        shutil.rmtree(instance_dir(name))
    print(f'{name}: destroyed')
    return 0


def cmd_status(name):
    cfg = load_config()
    d = instance_dir(name)
    if not d.exists():
        print(f'{name}: does not exist (instances: {", ".join(instances()) or "none"})')
        return 1
    rec = running(name)
    meta = read_json(state_dir('baseline') / 'meta.json') or {}
    disk = d / 'disk.raw'
    st = no_symlink(disk).stat() if disk.is_file() else None
    why = None if rec else unrecorded(name)
    state = f'running, pid {rec["pid"]}, console {rec["pty"]}' if rec else f'NOT STOPPED: {why}' if why else 'stopped'
    print(f'{name}: {state}')
    # Status keeps and shows no verification state: a stored result would go stale and attest falsely.
    if why:
        print('  isolation: NOT ATTESTED. No verification applies to this VM: verify only checks a recorded VM '
              f'(run: make stop NAME={name})')
    if rec:
        print('  isolation: NOT ATTESTED. "running" only means a recorded vfkit process exists; status neither '
              f'checks isolation nor remembers a past check (run: make verify NAME={name})')
        opts, devices, unknown = parse_argv(rec['argv'])
        print(f'  running: {opts.get("--cpus")} vCPU, {opts.get("--memory")} MiB; devices: '
              + ', '.join(x.split(',')[0] + ('(pty)' if x.endswith('pty') else '') for x in devices)
              + (f'; UNEXPECTED ARGS {unknown}' if unknown else ''))
        try:
            with console.console_lock(name):
                print('  console: free')
        except LabError:
            print('  console: busy (shell or verify attached)')
    print(f'  config:  {cfg["cpus"]} vCPU, {cfg["memory_mib"]} MiB, {cfg["disk_gib"]} GiB disk; network: none')
    print(f'  disk:    {st.st_size >> 30} GiB raw, {st.st_blocks * 512 >> 20} MiB allocated' if st else
          '  disk:    MISSING (make reset)')
    origin, current = build.instance_origin(name, meta)
    verdict = ('INCOMPLETE RESET: the last reset did not finish and start refuses it' if reset_incomplete(d) else
               'up to date' if current else 'STALE')
    print(f'  baseline: instance from {str(origin)[:16]}...; current {str(meta.get("disk.raw"))[:16]}... built '
          f'{meta.get("built", "?")}: ' + (verdict if verdict == 'up to date' else
                                           f'{verdict} (run: make reset NAME={name})'))
    print(f'  instances: {", ".join(instances())}')
    return 1 if why else 0


def cmd_shell(name):
    rec = running(name)
    if not rec:
        raise LabError(f'{name}: not running (make start NAME={name})')
    console.shell(name, rec['pty'])
    return 0


def cmd_verify(name):
    instance_dir(name, must_exist=True)
    return verify_mod.verify(name)[0]


def cmd_clean(_name=None):
    with build.build_lock(wait=False):      # refuses while a build, clone or pin update runs
        left = instances()
        if left:
            raise LabError(f'refusing: instances exist ({", ".join(left)}); destroy them first')
        for sub in ('baseline', 'baseline.work', 'downloads'):
            p = state_dir(sub)
            shutil.rmtree(p)
    print('removed cached baseline and downloads')
    return 0


def cmd_lock_packages(_name=None):
    with build.build_lock():
        build.lock_packages()
    return 0


COMMANDS = {'create': cmd_create, 'start': cmd_start, 'stop': cmd_stop, 'status': cmd_status,
            'shell': cmd_shell, 'verify': cmd_verify, 'reset': cmd_reset, 'destroy': cmd_destroy,
            'clean': cmd_clean, 'lock-packages': cmd_lock_packages}


def stop_leftovers():
    """Last line of defence, on the way out of main(): stop every VM this process launched and did
    not verify, and kill any vfkit child it still has (for example when a first signal landed
    inside the cleanup itself). Usually there is nothing to do."""
    if not (UNVERIFIED or CHILDREN):
        return
    with uninterruptible():
        for name in sorted(UNVERIFIED):
            try:
                stop(name)
                UNVERIFIED.discard(name)
            except (LabError, OSError) as e:
                try:
                    print(f'lab: error: could not stop {name}: {e}', file=sys.stderr)
                except OSError:     # stderr itself is gone; still deal with the rest
                    pass
        for proc in list(CHILDREN):
            reap(proc)


def main(argv=None):
    p = argparse.ArgumentParser(prog='lab', description='Disposable network-less lab VM (vfkit).')
    p.add_argument('command', choices=sorted(COMMANDS))
    p.add_argument('name', nargs='?', default='lab')
    a = p.parse_args(argv)
    handle_signals()
    code = 1
    try:
        try:
            code = COMMANDS[a.command](a.name)
        except (LabError, OSError) as e:
            try:
                print(f'lab: error: {e}', file=sys.stderr)
            except OSError:         # stderr itself is gone
                pass
    except KeyboardInterrupt:
        code = 130
    except Terminated as e:
        code = 128 + e.args[0]
    finally:
        stop_leftovers()
    return code
