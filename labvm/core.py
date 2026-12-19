"""Paths, configuration, lock file, integrity and process-identity helpers."""
import contextlib
import ctypes
import fcntl
import hashlib
import json
import os
import re
import signal
import struct
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / '.lab'                 # all state; tests point this elsewhere
CONFIG = ROOT / 'lab.json'
LOCKFILE = ROOT / 'image.lock.json'
GUEST = ROOT / 'guest'
NAME_RE = re.compile(r'^[a-z][a-z0-9-]{0,30}$')
LAUNCH_ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'}   # the only env vfkit gets
XPC_EXE = ('/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/'
           'com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine')
HEX = re.compile(r'^[0-9a-f]+$')
DOCKER = 'docker'                   # repo name of Docker's apt repository in the lock and package media


class LabError(Exception):
    pass


class Busy(LabError):
    pass


def state_dir(*parts):
    """Return .lab/<parts>, created 0700; refuses symlinks anywhere along the way."""
    p = LAB
    for part in ('',) + parts:
        p = p / part if part else p
        if p.is_symlink():
            raise LabError(f'refusing: {p} is a symlink')
        p.mkdir(mode=0o700, exist_ok=True)
        if not p.is_dir():
            raise LabError(f'refusing: {p} is not a directory')
        os.chmod(p, 0o700)
    return p


def instance_dir(name, must_exist=False):
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise LabError(f'invalid instance name {name!r} (must match {NAME_RE.pattern})')
    base = state_dir('instances')
    d = base / name
    if d.is_symlink():
        raise LabError(f'refusing: instance path {d} is a symlink')
    if d.exists() and (not d.is_dir() or d.resolve().parent != base.resolve()):
        raise LabError(f'refusing: {d} does not resolve inside {base}')
    if must_exist and not d.is_dir():
        raise LabError(f'no such instance: {name} (run: make create NAME={name})')
    return d


def no_symlink(p):
    if Path(p).is_symlink():
        raise LabError(f'refusing: {p} is a symlink')
    return Path(p)


def instances():
    base = state_dir('instances')
    return sorted(p.name for p in base.iterdir() if NAME_RE.fullmatch(p.name))


def host_mem_mib():
    return os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE') // (1 << 20)


def config_limits():
    return {'cpus': (1, os.cpu_count() or 1),
            'memory_mib': (1024, host_mem_mib() * 3 // 4),
            'disk_gib': (8, 1024)}


def load_config(path=None):
    path = path or CONFIG
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise LabError(f'{Path(path).name}: {e}')
    limits = config_limits()
    if not isinstance(data, dict) or set(data) != set(limits):
        raise LabError(f'{Path(path).name}: must contain exactly the keys {sorted(limits)}')
    for key, (lo, hi) in limits.items():
        v = data[key]
        if type(v) is not int or not lo <= v <= hi:
            raise LabError(f'{Path(path).name}: {key}={v!r} is outside [{lo}, {hi}]')
    return data


def _need(cond, what):
    if not cond:
        raise LabError(f'image.lock.json: invalid {what}')


def load_lock(path=None, data=None):
    """The validated lock file. `data` (its bytes, already read) is parsed instead of reading the file,
    so a caller can hash and parse one and the same snapshot."""
    try:
        lock = json.loads(Path(path or LOCKFILE).read_bytes() if data is None else data)
    except (OSError, ValueError) as e:
        raise LabError(f'image.lock.json: {e}')
    _need(isinstance(lock, dict), 'document')
    https = lambda u: isinstance(u, str) and u.startswith('https://') and ' ' not in u  # noqa: E731
    digest = lambda d, n: isinstance(d, str) and len(d) == n and HEX.match(d)  # noqa: E731
    v, im = lock.get('vfkit', {}), lock.get('image', {})
    _need(https(v.get('url')) and digest(v.get('sha256'), 64), 'vfkit url/sha256')
    _need(re.fullmatch(r'[A-Z0-9]{10}', v.get('team_id', '')), 'vfkit team_id')
    _need(re.fullmatch(r'v[0-9.]+', v.get('version', '')), 'vfkit version')
    _need(https(im.get('url')) and digest(im.get('sha512'), 128) and im['url'].endswith('.tar.xz'), 'image')
    names = set()
    for r in lock.get('repos', []):
        _need(re.fullmatch(r'[a-z-]+', r.get('name', '')) and https(r.get('url')), 'repo name/url')
        _need(re.fullmatch(r'[a-z-]+', r.get('suite', '')), 'repo suite')
        _need(digest(r.get('inrelease_sha256'), 64) and digest(r.get('packages_sha256'), 64), 'repo digests')
        names.add(r['name'])
    _need(names and all(re.fullmatch(r'[a-z0-9.+-]+', p) for p in lock.get('packages', [])), 'packages')
    dk = lock.get('docker')
    _need(isinstance(dk, dict) and DOCKER not in names, 'docker section')
    s = lambda k: dk.get(k) if isinstance(dk.get(k), str) else ''  # noqa: E731
    url = r'https://[a-z0-9.-]+(/[A-Za-z0-9._-]+)*'
    _need(re.fullmatch(url, s('url')) and re.fullmatch(url, s('key_url')) and '..' not in s('url') + s('key_url'),
          'docker url/key_url')
    _need(digest(s('key_sha256'), 64) and re.fullmatch(r'[0-9A-F]{40}', s('key_fingerprint')),
          'docker key_sha256/key_fingerprint')
    _need(re.fullmatch(r'[a-z]+', s('suite')) and re.fullmatch(r'[a-z]+', s('component')), 'docker suite/component')
    pk = dk.get('packages')
    _need(isinstance(pk, dict) and pk and all(
        re.fullmatch(r'[a-z0-9][a-z0-9.+-]*', n) and isinstance(v, str)
        and re.fullmatch(r'([0-9]+:)?[0-9][A-Za-z0-9.+~-]*', v) for n, v in pk.items()), 'docker packages')
    docker_path = re.escape(f"dists/{dk['suite']}/pool/{dk['component']}/arm64/") + r'[A-Za-z0-9._+~-]+_arm64\.deb'
    for d in lock.get('debs', []):
        _need(isinstance(d, dict) and isinstance(d.get('repo'), str) and d['repo'] in names | {DOCKER}
              and digest(d.get('sha256'), 64) and type(d.get('size')) is int and isinstance(d.get('path'), str),
              'deb entry')
        path = docker_path if d['repo'] == DOCKER else r'pool/[A-Za-z0-9._+~/-]+\.deb'
        _need(re.fullmatch(path, d.get('path', '')) and '..' not in d['path'], 'deb path')
    return lock


def file_hash(path, algo='sha256'):
    h = hashlib.new(algo)
    with open(no_symlink(path), 'rb', buffering=0) as f:
        for chunk in iter(lambda: f.read(8 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def sparse_digest(path):
    """sha256 over (size, data extents) so a mostly-empty 32 GiB raw disk hashes in seconds.

    Holes are skipped via SEEK_DATA/SEEK_HOLE; any change to content, size or extent
    layout changes the digest. It is not the plain sha256 of the file."""
    h = hashlib.sha256(b'lab-sparse-sha256-v1\0')
    fd = os.open(no_symlink(path), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        size = os.fstat(fd).st_size
        h.update(struct.pack('<Q', size))
        off = 0
        while off < size:
            try:
                start = os.lseek(fd, off, os.SEEK_DATA)
            except OSError:   # ENXIO: only a hole remains
                break
            end = os.lseek(fd, start, os.SEEK_HOLE)
            h.update(struct.pack('<QQ', start, end - start))
            os.lseek(fd, start, os.SEEK_SET)
            left = end - start
            while left:
                chunk = os.read(fd, min(left, 8 << 20))
                if not chunk:
                    raise LabError(f'short read in {path}')
                h.update(chunk)
                left -= len(chunk)
            off = end
    finally:
        os.close(fd)
    return h.hexdigest()


def write_json(path, data, mode=0o600):
    path = no_symlink(path)
    tmp = path.with_name(f'.{path.name}.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'w') as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write('\n')
    os.replace(tmp, path)


def read_json(path):
    try:
        return json.loads(no_symlink(path).read_text())
    except (OSError, ValueError):
        return None


@contextlib.contextmanager
def flocked(path, wait=False):
    fd = os.open(no_symlink(path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            raise Busy(f'{Path(path).parent.name}: busy ({Path(path).name} is held by another lab command)')
        yield
    finally:
        os.close(fd)


def run(argv, **kw):
    """Run a host tool with a minimal environment and captured text output."""
    kw.setdefault('env', dict(LAUNCH_ENV, LC_ALL='C'))
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, **kw)


# ---- process identity (macOS sysctl / libproc via ctypes) ----------------------
_libc = ctypes.CDLL(None, use_errno=True)
CTL_KERN, KERN_ARGMAX, KERN_PROC, KERN_PROC_PID, KERN_PROCARGS2 = 1, 8, 14, 1, 49


def _sysctl(mib, size):
    arr = (ctypes.c_int * len(mib))(*mib)
    buf = ctypes.create_string_buffer(size)
    n = ctypes.c_size_t(size)
    if _libc.sysctl(arr, len(mib), buf, ctypes.byref(n), None, ctypes.c_size_t(0)) != 0:
        return None
    return buf.raw[:n.value]


def exe_path(pid):
    """Executable path of a live process (libproc), or None."""
    buf = ctypes.create_string_buffer(4096)
    if type(pid) is not int or pid <= 1 or _libc.proc_pidpath(pid, buf, 4096) <= 0:
        return None
    return buf.value.decode('utf-8', 'replace')


def user_pids():
    """Every pid of this user. Raises unless ps succeeded and listed this process itself: a failed
    listing must never read as "no processes"."""
    r = run(['/bin/ps', '-U', str(os.getuid()), '-o', 'pid='])
    words = r.stdout.split()
    pids = [int(p) for p in words if p.isdigit()]
    if r.returncode != 0 or len(pids) != len(words) or os.getpid() not in pids:
        raise LabError(f'cannot list processes (ps exit {r.returncode}: {safe_text(r.stderr.strip(), 200)})')
    return pids


# ---- signals -------------------------------------------------------------------
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
_held = {'on': False, 'pending': None}


class Terminated(BaseException):
    """SIGTERM/SIGHUP turned into an exception so cleanup (stopping a VM) still runs."""


def _interrupt(signum):
    # From the first signal on the process is terminating: later ones are ignored, so they
    # cannot interrupt the cleanup this exception starts.
    for s in SIGNALS:
        signal.signal(s, signal.SIG_IGN)
    raise KeyboardInterrupt() if signum == signal.SIGINT else Terminated(signum)


def on_signal(signum, _frame):
    if _held['on']:
        _held['pending'] = _held['pending'] or signum
    else:
        _interrupt(signum)


def handle_signals():
    """SIGINT, SIGTERM and SIGHUP raise KeyboardInterrupt / Terminated (exit 130 / 128+n)."""
    for s in SIGNALS:
        signal.signal(s, on_signal)


@contextlib.contextmanager
def signals_held():
    """Raise a signal that arrives inside the block only when the block ends. This is done in
    Python, not by blocking or ignoring signals in the OS, so a child started inside the block
    (vfkit) does not inherit a changed signal disposition."""
    outer = _held['on']
    _held['on'] = True
    try:
        yield
    finally:
        _held['on'] = outer
        if not outer and _held['pending']:
            signum, _held['pending'] = _held['pending'], None
            _interrupt(signum)


@contextlib.contextmanager
def uninterruptible():
    """Hold off SIGINT/SIGTERM/SIGHUP so a cleanup step (stopping a VM) runs to completion."""
    old = [signal.signal(s, signal.SIG_IGN) for s in SIGNALS]
    try:
        yield
    finally:
        for s, h in zip(SIGNALS, old):
            signal.signal(s, h)


def fsync_dir(d):
    fd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def identity(pid):
    """Executable path, argv, environment and start time of pid, or None if unavailable."""
    if type(pid) is not int or pid <= 1:
        return None
    kp = _sysctl([CTL_KERN, KERN_PROC, KERN_PROC_PID, pid], 1024)
    if not kp or len(kp) < 16:
        return None
    sec, usec = struct.unpack('<qi', kp[:12])     # kp_proc.p_starttime
    exe = exe_path(pid)
    if not exe:
        return None
    argmax = struct.unpack('<i', _sysctl([CTL_KERN, KERN_ARGMAX], 4))[0]
    raw = _sysctl([CTL_KERN, KERN_PROCARGS2, pid], argmax)
    if not raw:
        return None
    argc = struct.unpack('<i', raw[:4])[0]
    rest = raw[4:].split(b'\0', 1)[1].lstrip(b'\0').split(b'\0')
    argv, env = rest[:argc], []
    for item in rest[argc:]:
        if not item:
            break
        env.append(item)
    dec = lambda b: b.decode('utf-8', 'replace')  # noqa: E731
    return {'pid': pid, 'exe': exe, 'argv': [dec(a) for a in argv],
            'env': [dec(e) for e in env], 'start': f'{sec}.{usec:06d}'}


def safe_text(s, limit=300):
    """Render untrusted (guest-controlled) text harmlessly for the host terminal."""
    out = ''.join(c if 32 <= ord(c) < 127 else f'\\x{ord(c):02x}' if ord(c) < 256 else '?' for c in str(s))
    return out if len(out) <= limit else out[:limit] + '...'
