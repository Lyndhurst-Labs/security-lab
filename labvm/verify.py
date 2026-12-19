"""Runtime isolation checks. Host-side evidence is authoritative; guest-side
evidence comes from a possibly compromised guest and only corroborates it.

Every check reports PASS, FAIL or NOT RUN. A check passes only when it positively
observes what it claims; missing tools, unparsable output, a stopped VM or a busy
console give NOT RUN, which still fails verification."""
import collections
import re
import secrets

from . import core
from .console import Session, console_lock
from .core import GUEST, LAUNCH_ENV, XPC_EXE, Busy, LabError, instance_dir, load_config, load_lock, run, safe_text
from .vm import check_vfkit, disk_ok, parse_argv, render_argv, running, vfkit_path, xpc_pids

PASS, FAIL, NOTRUN = 'PASS', 'FAIL', 'NOT RUN'
HOST = ['H-BINARY', 'H-ARGV', 'H-DEVICES', 'H-LIMITS', 'H-FILES', 'H-SOCKETS', 'H-ENV', 'H-DISK']
GUEST_IDS = ['G-VIRTIO', 'G-PCI', 'G-NETDEV', 'G-ROUTES', 'G-MOUNTS', 'G-BLOCK', 'G-VSOCK', 'G-PORTS',
             'G-CREDS', 'G-CPU', 'G-MEM', 'G-DOCKERD', 'G-DOCKER-RUN']
SYSTEM_PREFIXES = ('/System/', '/usr/lib/', '/usr/share/', '/private/var/db/', '/Library/Preferences/Logging/')
OK_FD_TYPES = {'REG', 'DIR', 'CHR', 'KQUEUE', 'PIPE'}
VIRTIO_ALLOWED = collections.Counter({2: 1, 3: 1, 4: 1})            # blk, console, rng
PCI_VIRTIO = {'0x1042': 2, '0x1043': 3, '0x1044': 4}                 # modern virtio-pci ids
BAD_FS = re.compile(r'^(virtiofs|9p|nfs4?|cifs|smb3|fuse(\..*)?|fuseblk|vboxsf|ceph)$')


class Result:
    def __init__(self, cid, status, evidence, side):
        self.id, self.status, self.evidence, self.side = cid, status, evidence, side

    def line(self):
        ev = str(self.evidence).replace(str(core.LAB) + '/', '.lab/')   # keep the 400-char budget for facts
        return f'{self.status:8} {self.id:13} [{self.side}] {safe_text(ev, 400)}'


def parse_lsof(text):
    """lsof -F ftn output -> [(pid, fd, type, name)]; every descriptor is kept, named or not.
    Raises LabError on anything else, including a descriptor without a type."""
    rows, pid = [], None
    for line in text.splitlines():
        k, v = line[:1], line[1:]
        if k == 'p' and v.isdigit():
            pid = int(v)
        elif k == 'f' and v and pid is not None:
            rows.append([pid, v, None, ''])
        elif k in ('t', 'n') and rows and rows[-1][0] == pid:
            rows[-1][2 if k == 't' else 3] = v
        else:
            raise LabError(f'unexpected lsof output line {safe_text(line, 80)!r}')
    if any(r[2] is None for r in rows):
        raise LabError('lsof listed a descriptor without a type')
    return [tuple(r) for r in rows]


def lsof(pids):
    """(rows, problem) for the open files of pids. problem is None only for a run that completed as
    a healthy one does (exit 0, nothing on stderr, well-formed output); rows of a failed run are
    still returned, so a violation they show is not lost."""
    r = run(['/usr/sbin/lsof', '-n', '-P', '-w', '-F', 'ftn', '-p', ','.join(map(str, pids))])
    try:
        rows = parse_lsof(r.stdout)
    except LabError as e:
        return [], str(e)
    if r.returncode != 0 or r.stderr.strip():
        return rows, f'lsof exit {r.returncode}: {safe_text(r.stderr.strip(), 120) or "no message"}'
    return rows, None


def lsof_controls(name, rec, xpc):
    """Entries a complete listing always has (measured on healthy VMs): vfkit's executable, working
    directory and log, and the VM XPC process's executable. The disk on XPC is checked separately
    because its descriptor number varies."""
    d = instance_dir(name)
    return [(rec['pid'], 'txt', 'REG', rec['exe']), (rec['pid'], 'cwd', 'DIR', str(d)),
            (rec['pid'], '1', 'REG', str(d / 'vfkit.log')), (rec['pid'], '2', 'REG', str(d / 'vfkit.log')),
            (xpc, 'txt', 'REG', XPC_EXE)]


def argv_problems(argv, name):
    """Device/option allowlist applied to a (running) vfkit argv."""
    d = instance_dir(name)
    opts, devices, unknown = parse_argv(argv)
    want = [f'virtio-blk,path={d / "disk.raw"}', 'virtio-rng', 'virtio-serial,pty']
    bad = [x for x in devices if x not in want] + [f'unexpected argument {u}' for u in unknown]
    if sorted(devices) != want:
        bad.append(f'device list is not exactly {want}')
    if opts.get('--bootloader') != f'efi,variable-store={d / "efi.vars"}':
        bad.append(f"bootloader {opts.get('--bootloader')}")
    if set(opts) != {'--cpus', '--memory', '--bootloader'}:
        bad.append(f'options {sorted(opts)}')
    return opts, devices, bad


def host_checks(name, rec, cfg, lock):
    d, out = instance_dir(name), {}
    add = lambda cid, ok, ev: out.__setitem__(cid, Result(cid, PASS if ok else FAIL, ev, 'host'))  # noqa: E731
    vf = str(vfkit_path(lock).resolve())
    try:
        add('H-BINARY', rec['exe'] == vf, f"running exe {rec['exe']}; {check_vfkit(vfkit_path(lock), lock)}")
    except LabError as e:
        add('H-BINARY', False, str(e))
    expected = render_argv(name, cfg, lock)
    extra = [a for a in rec['argv'] if a not in expected]
    missing = [a for a in expected if a not in rec['argv']]
    add('H-ARGV', rec['argv'] == expected, 'running argv == argv rendered from current lab.json' if
        rec['argv'] == expected else f'drift: running has {extra or "reordered args"}, config expects {missing}')
    opts, devices, bad = argv_problems(rec['argv'], name)
    add('H-DEVICES', not bad, f'devices {devices}' + (f'; not allowed: {bad}' if bad else ''))
    lim = (opts.get('--cpus'), opts.get('--memory'))
    add('H-LIMITS', lim == (str(cfg['cpus']), str(cfg['memory_mib'])),
        f'running --cpus {lim[0]} --memory {lim[1]}; configured {cfg["cpus"]} / {cfg["memory_mib"]}')
    # H-FILES / H-SOCKETS: FAIL on any violation seen; otherwise NOT RUN unless the listing of both
    # processes is provably complete (lsof succeeded and every entry known to be open is in it).
    rows, problem = [], None
    try:
        xpcs = xpc_pids(d / 'disk.raw')
    except LabError as e:
        xpcs, problem = [], str(e)
    if problem is None and len(xpcs) != 1:
        problem = f'VM XPC processes holding the disk: {xpcs} (need exactly one)'
    if problem is None:
        rows, problem = lsof([rec['pid'], xpcs[0]])
        missing = [c for c in lsof_controls(name, rec, xpcs[0]) if c not in rows]
        if not any(p == xpcs[0] and fd.isdigit() and t == 'REG' and n == str(d / 'disk.raw')
                   for p, fd, t, n in rows):
            missing.append((xpcs[0], '<fd>', 'REG', str(d / 'disk.raw')))
        if problem is None and missing:
            problem = f'listing lacks entries known to be open: {missing}'
    allowed = {str(d), str(d / 'disk.raw'), str(d / 'efi.vars'), str(d / 'vfkit.log'), vf, '/',
               '/dev/null', '/dev/ptmx', rec['pty']}
    socks = [f'{p}:{fd}:{t}:{n}' for p, fd, t, n in rows if t in ('IPv4', 'IPv6', 'unix', 'systm', 'NDRV')]
    odd = [f'{p}:{fd}:{t}:{n}' for p, fd, t, n in rows
           if t not in OK_FD_TYPES and f'{p}:{fd}:{t}:{n}' not in socks]
    odd += [f'{p}:{fd}:{t}:{n}' for p, fd, t, n in rows if (t in ('REG', 'DIR', 'CHR') or not n)
            and n not in allowed and not n.startswith(SYSTEM_PREFIXES)]
    where = f'vfkit {rec["pid"]} + VM XPC {xpcs[0]}' if len(xpcs) == 1 else f'vfkit {rec["pid"]}'
    for cid, bad, ev in (('H-FILES', odd, f'{len(rows)} open files on {where}; unexpected: {odd or "none"}'),
                         ('H-SOCKETS', socks, f'sockets on {where}: {socks or "none"}')):
        if bad:
            add(cid, False, ev)
        elif problem:
            out[cid] = Result(cid, NOTRUN, f'incomplete listing ({problem}); {ev}', 'host')
        else:
            add(cid, True, f'{ev}; listing complete (lsof exit 0, known entries present)')
    names = sorted(e.split('=', 1)[0] for e in rec['env'])
    add('H-ENV', 'PATH' in names and set(names) <= set(LAUNCH_ENV), f'vfkit environment names: {names}')
    try:
        add('H-DISK', f'virtio-blk,path={d / "disk.raw"}' in devices,
            disk_ok(d / 'disk.raw', cfg['disk_gib'] << 30))
    except (LabError, OSError) as e:
        add('H-DISK', False, str(e))
    return [out[c] for c in HOST]


def cpu_count(spec):
    n = 0
    for part in spec.split(','):
        lo, _, hi = part.partition('-')
        n += int(hi or lo) - int(lo) + 1
    return n


LISTS = ('virtio', 'pci', 'netdev', 'routeget', 'mount', 'block', 'vport', 'envhit', 'tcplisten')
ROUTE_TARGETS = ('192.0.2.1', '169.254.169.254', '2001:db8::1')
COUNT = r'[0-9]+'
FACT_FORMAT = {k: re.compile(v) for k, v in dict({
    'virtio': r'0x[0-9a-f]{4} \S+', 'pci': r'0x[0-9a-f]{4} 0x[0-9a-f]{4} 0x[0-9a-f]{6}', 'netdev': r'\S+ [01]',
    'routeget': r'(192\.0\.2\.1|169\.254\.169\.254|2001:db8::1) .+', 'mount': r'\S+ \S+', 'block': r'\S+ [0-9]+',
    'vport': r'\S+( .*)?', 'envhit': r'[0-9]+ [A-Z][A-Z0-9_]*', 'tcplisten': r'LISTEN +[0-9]+ +[0-9]+ +\S+ +\S+.*',
    'defroute4': COUNT, 'defroute6': COUNT, 'envscan': COUNT, 'memtotal_kb': COUNT,
    'cpus_online': r'[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*', 'dockerd': r'[a-z-]+', 'ss_ok': r'[01]',
    'dockerrun': r'[ -~]+', 'end': r'1'}, **{f'{k}_n': COUNT for k in LISTS}).items()}


class Facts(dict):
    """Probe facts {key: [well-formed values]}; `malformed` names the keys that also had a bad value."""
    malformed = frozenset()


def parse_facts(text):
    """Probe output -> Facts. Well-formed values are kept; a key with any malformed value is also
    recorded in .malformed, so checks that need it are NOT RUN unless the well-formed values already
    show a violation. Lines that are not facts, and unknown keys, are ignored."""
    facts, bad = Facts(), set()
    for line in text.splitlines():
        if line.startswith('F '):
            key, _, val = line[2:].partition(' ')
            if key in FACT_FORMAT:
                val = val.strip()
                if FACT_FORMAT[key].fullmatch(val):
                    facts.setdefault(key, []).append(val)
                else:
                    bad.add(key)
    facts.malformed = frozenset(bad)
    return facts


def guest_checks(facts, cfg, nonce):
    """Evaluate probe facts into results; pure function for testing.

    For every check: FAIL if well-formed data shows a violation. Otherwise NOT RUN unless everything
    the check depends on is present, well formed, single where one value is expected, and complete
    (a list's row count equals the count the probe printed after its scan finished). PASS only on
    complete, clean data."""
    out, bad = {}, getattr(facts, 'malformed', frozenset())

    def seen(k):                    # every well-formed value, complete or not
        return facts.get(k) or []

    def shown(vals):                # evidence: a single value as itself
        return vals[0] if len(vals) == 1 else vals

    def one(k):                     # the single well-formed value, or None
        v = seen(k)
        return v[0] if len(v) == 1 and k not in bad else None

    def rows(k, may_be_empty=False):    # the complete list, or None
        v, n = seen(k), one(f'{k}_n')
        ok = k not in bad and n is not None and int(n) == len(v) and (v or may_be_empty)
        return v if ok else None

    def judge(cid, needs, violation, clean, ev):
        lacking = [k for k, v in needs.items() if v is None]
        if violation:
            out[cid] = Result(cid, FAIL, ev, 'guest')
        elif lacking:
            out[cid] = Result(cid, NOTRUN, f'missing, malformed or incomplete: {"/".join(lacking)}; {ev}', 'guest')
        else:
            out[cid] = Result(cid, PASS if clean else FAIL, ev, 'guest')

    over = lambda c, allowed: any(c[i] > allowed[i] for i in c)  # noqa: E731
    ids = collections.Counter(int(v.split()[0], 16) for v in seen('virtio'))
    judge('G-VIRTIO', {'virtio': rows('virtio')}, over(ids, VIRTIO_ALLOWED), ids == VIRTIO_ALLOWED,
          f'virtio device ids {dict(ids)}; allowed {dict(VIRTIO_ALLOWED)}')

    pci = [v.split() for v in seen('pci')]
    virtio = collections.Counter(PCI_VIRTIO.get(dv) for vd, dv, _ in pci if vd == '0x1af4')
    other = [v for v in seen('pci') if not (v.startswith('0x1af4 ') or v.endswith(' 0x060000'))]
    judge('G-PCI', {'pci': rows('pci')}, bool(other) or over(virtio, VIRTIO_ALLOWED),
          virtio == VIRTIO_ALLOWED, f'pci: {seen("pci")}')

    nics = [v.split()[0] for v in seen('netdev') if v.split()[-1] != '0']
    judge('G-NETDEV', {'netdev': rows('netdev')}, bool(nics), True,
          f'interfaces {[v.split()[0] for v in seen("netdev")]}; backed by a device: {nics}')

    gets = [v.split(' ', 1) for v in seen('routeget')]
    reach = [a for a, t in gets if 'unreachable' not in t.lower()]
    rg = rows('routeget')
    routes = [v for k in ('defroute4', 'defroute6') for v in seen(k)]
    judge('G-ROUTES', {'defroute4': one('defroute4'), 'defroute6': one('defroute6'),
                       'routeget': rg if rg and sorted(a for a, _ in gets) == sorted(ROUTE_TARGETS) else None},
          any(v != '0' for v in routes) or bool(reach), True,
          f"default routes v4={shown(seen('defroute4'))} v6={shown(seen('defroute6'))}; route get: {dict(gets)}")

    badfs = [v for v in seen('mount') if BAD_FS.match(v.split()[0])]
    judge('G-MOUNTS', {'mount': rows('mount')}, bool(badfs), True,
          f'{len(seen("mount"))} mounts; shared/network filesystems: {badfs or "none"}')

    want = ('vda', str(cfg['disk_gib'] << 21))
    real = [tuple(v.split()) for v in seen('block')]
    real = [b for b in real if not (re.fullmatch(r'(loop|ram|zram)\d+', b[0]) and b[1] == '0')]
    judge('G-BLOCK', {'block': rows('block')}, any(b != want for b in real), real == [want],
          f'block devices (512B sectors): {real}; expected {want[0]}={want[1]}')

    vs = [v for v in seen('virtio') if int(v.split()[0], 16) == 19]
    judge('G-VSOCK', {'virtio': rows('virtio')}, bool(vs), True, f'virtio-vsock devices: {vs or "none"}')

    ports = seen('vport')
    judge('G-PORTS', {'vport': rows('vport', may_be_empty=True)},
          len(ports) > 1 or any(int(n) > 1 for n in seen('vport_n')), True,
          f"/sys/class/virtio-ports lists {shown(seen('vport_n'))} port(s): {ports}; at most the console allowed")

    hits, scanned = seen('envhit'), one('envscan')
    judge('G-CREDS', {'envhit': rows('envhit', may_be_empty=True),
                      'envscan': scanned if scanned and int(scanned) > 0 else None},
          bool(hits) or any(int(n) > 0 for n in seen('envhit_n')), True,
          f"scanned {shown(seen('envscan'))} process environments; credential/canary variables: {hits or 'none'}")

    cpus = [cpu_count(v) for v in seen('cpus_online')]
    judge('G-CPU', {'cpus_online': one('cpus_online')}, any(n != cfg['cpus'] for n in cpus), True,
          f'{shown(cpus)} CPUs online; configured {cfg["cpus"]}')

    kbs, lim = [int(v) for v in seen('memtotal_kb')], cfg['memory_mib'] * 1024
    judge('G-MEM', {'memtotal_kb': one('memtotal_kb')}, any(not lim * 0.8 <= kb <= lim for kb in kbs), True,
          f'MemTotal {shown(kbs)} kB; limit {lim} kB')

    tcp = [v for v in seen('tcplisten') if re.search(r'dockerd|containerd|docker-proxy', v)]
    judge('G-DOCKERD', {'dockerd': one('dockerd'), 'ss_ok': '1' if one('ss_ok') == '1' else None,
                        'tcplisten': rows('tcplisten', may_be_empty=True)},
          bool(tcp) or any(v != 'active' for v in seen('dockerd')), True,
          f"docker.service {shown(seen('dockerd'))}; docker TCP listeners: {tcp or 'none'}")

    judge('G-DOCKER-RUN', {'dockerrun': one('dockerrun')}, any(v != nonce for v in seen('dockerrun')), True,
          f"docker run --network none lab/busybox:local echo <nonce> -> {shown(seen('dockerrun'))!r}")
    return [out[c] for c in GUEST_IDS]


def probe(name, rec, timeout=150):
    """Run the probe over the console. Returns (facts, nonce) or (None, reason)."""
    nonce = secrets.token_hex(8)
    try:
        with console_lock(name):
            s = Session(rec['pty'])
            try:
                rc, text = s.run_script((GUEST / 'probe.sh').read_bytes(), nonce, timeout)
            finally:
                s.close()
    except Busy:
        return None, 'console busy (a shell is attached?)'
    except (TimeoutError, LabError, OSError) as e:
        return None, f'no probe output: {e}'
    facts = parse_facts(text)
    if facts.get('end') != ['1'] or 'end' in facts.malformed:
        return None, f'probe incomplete (rc={rc})'
    return facts, nonce


def verify(name, quiet=False):
    """Run all checks; returns (exit code, results). 0 only if every check is PASS."""
    cfg, lock = load_config(), load_lock()
    rec = running(name)
    if not rec:                     # an unrecorded VM may still be running; verify cannot see it
        why = f'no recorded VM is running (see: make status NAME={name})'
        results = [Result(c, NOTRUN, why, 'host') for c in HOST]
        results += [Result(c, NOTRUN, why, 'guest') for c in GUEST_IDS]
    else:
        host = host_checks(name, rec, cfg, lock)
        facts, nonce = probe(name, rec)
        results = host + (guest_checks(facts, cfg, nonce) if facts else
                          [Result(c, NOTRUN, nonce, 'guest') for c in GUEST_IDS])
    fails = sum(r.status == FAIL for r in results)
    notrun = sum(r.status == NOTRUN for r in results)
    code = 1 if fails else 2 if notrun else 0
    if not quiet:
        for r in results:
            print(r.line())
        print(f'{name}: ISOLATION VERIFIED ({len(results)} checks PASS; host evidence authoritative, '
              f'guest evidence corroborating)' if code == 0 else
              f'{name}: ISOLATION NOT VERIFIED ({fails} FAIL, {notrun} NOT RUN)')
    return code, results
