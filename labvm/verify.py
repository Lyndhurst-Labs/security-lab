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
from .core import GUEST, LAUNCH_ENV, Busy, LabError, instance_dir, load_config, load_lock, run, safe_text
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
    """lsof -F ftn output -> [(pid, fd, type, name)]; every descriptor is kept, named or not."""
    rows, pid = [], None
    for line in text.splitlines():
        k, v = line[:1], line[1:]
        if k == 'p':
            pid = int(v)
        elif k == 'f':
            rows.append([pid, v, '', ''])
        elif k in ('t', 'n') and rows:
            rows[-1][2 if k == 't' else 3] = v
    return [tuple(r) for r in rows]


def lsof(pids):
    return parse_lsof(run(['/usr/sbin/lsof', '-n', '-P', '-w', '-F', 'ftn', '-p', ','.join(map(str, pids))]).stdout)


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
    xpcs = xpc_pids(d / 'disk.raw')
    pids = {rec['pid']} | set(xpcs[:1])
    rows = lsof(sorted(pids)) if len(xpcs) == 1 else []
    if len(xpcs) != 1 or {p for p, *_ in rows} != pids:
        why = f'VM XPC processes holding the disk: {xpcs}; lsof listed {len(rows)} fds (need both processes)'
        for cid in ('H-FILES', 'H-SOCKETS'):
            out[cid] = Result(cid, NOTRUN, why, 'host')
    else:
        allowed = {str(d), str(d / 'disk.raw'), str(d / 'efi.vars'), str(d / 'vfkit.log'), vf, '/',
                   '/dev/null', '/dev/ptmx', rec['pty']}
        socks = [f'{p}:{fd}:{t}:{n}' for p, fd, t, n in rows if t in ('IPv4', 'IPv6', 'unix', 'systm', 'NDRV')]
        odd = [f'{p}:{fd}:{t}:{n}' for p, fd, t, n in rows
               if t not in OK_FD_TYPES and f'{p}:{fd}:{t}:{n}' not in socks]
        odd += [f'{p}:{fd}:{t}:{n}' for p, fd, t, n in rows if (t in ('REG', 'DIR', 'CHR') or not n)
                and n not in allowed and not n.startswith(SYSTEM_PREFIXES)]
        add('H-FILES', not odd, f'{len(rows)} open files on vfkit {rec["pid"]} + VM XPC {xpcs[0]}; '
            f'unexpected: {odd or "none"}')
        add('H-SOCKETS', not socks, f'sockets: {socks or "none"}')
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


def guest_checks(facts, cfg, nonce):
    """Evaluate raw probe facts {key: [values]} into results; pure function for testing."""
    out = {}

    def add(cid, ok, ev):
        out[cid] = Result(cid, PASS if ok else FAIL, ev, 'guest')

    def have(cid, *keys):
        if all(facts.get(k) for k in keys):
            return True
        out[cid] = Result(cid, NOTRUN, f'no observation for {"/".join(keys)}', 'guest')
        return False

    if have('G-VIRTIO', 'virtio'):
        ids = collections.Counter(int(v.split()[0], 16) for v in facts['virtio'])
        add('G-VIRTIO', ids == VIRTIO_ALLOWED, f'virtio device ids {dict(ids)}; allowed {dict(VIRTIO_ALLOWED)}')
    if have('G-PCI', 'pci'):
        devs = [v.split() for v in facts['pci']]
        virtio = collections.Counter(PCI_VIRTIO.get(dv) for vd, dv, *_ in devs if vd == '0x1af4')
        other = [v for v in facts['pci'] if not (v.startswith('0x1af4 ') or v.endswith(' 0x060000'))]
        add('G-PCI', virtio == VIRTIO_ALLOWED and not other, f'pci: {facts["pci"]}')
    if have('G-NETDEV', 'netdev'):
        nics = [v.split()[0] for v in facts['netdev'] if v.split()[-1] != '0']
        add('G-NETDEV', not nics, f'interfaces {[v.split()[0] for v in facts["netdev"]]}; backed by a device: {nics}')
    if have('G-ROUTES', 'defroute4', 'defroute6', 'routeget'):
        gets = dict(v.split(' ', 1) for v in facts['routeget'] if ' ' in v)
        unreach = all('unreachable' in gets.get(a, '').lower() for a in ('192.0.2.1', '169.254.169.254', '2001:db8::1'))
        add('G-ROUTES', facts['defroute4'] == ['0'] and facts['defroute6'] == ['0'] and unreach,
            f"default routes v4={facts['defroute4']} v6={facts['defroute6']}; route get: {gets}")
    if have('G-MOUNTS', 'mount'):
        bad = [v for v in facts['mount'] if BAD_FS.match(v.split()[0])]
        add('G-MOUNTS', not bad, f'{len(facts["mount"])} mounts; shared/network filesystems: {bad or "none"}')
    if have('G-BLOCK', 'block'):
        blocks = dict(v.split() for v in facts['block'])
        real = {k: v for k, v in blocks.items() if not (re.match(r'(loop|ram|zram)\d+$', k) and v == '0')}
        size = cfg['disk_gib'] << 21
        add('G-BLOCK', real == {'vda': str(size)}, f'block devices (512B sectors): {real}; expected vda={size}')
    if have('G-VSOCK', 'virtio'):
        vs = [v for v in facts['virtio'] if int(v.split()[0], 16) == 19]
        add('G-VSOCK', not vs, f'virtio-vsock devices: {vs or "none"}')
    if have('G-PORTS', 'vportscan'):
        ports = facts.get('vport', [])
        add('G-PORTS', len(ports) <= 1 and facts['vportscan'] == [str(len(ports))],
            f"/sys/class/virtio-ports lists {facts['vportscan'][0]} port(s): {ports}; at most the console allowed")
    if have('G-CREDS', 'envscan'):
        hits = facts.get('envhit', [])
        add('G-CREDS', not hits and int(facts['envscan'][0]) > 0,
            f"scanned {facts['envscan'][0]} process environments; credential/canary variables: {hits or 'none'}")
    if have('G-CPU', 'cpus_online'):
        n = cpu_count(facts['cpus_online'][0])
        add('G-CPU', n == cfg['cpus'], f'{n} CPUs online; configured {cfg["cpus"]}')
    if have('G-MEM', 'memtotal_kb'):
        kb, lim = int(facts['memtotal_kb'][0]), cfg['memory_mib'] * 1024
        add('G-MEM', lim * 0.8 <= kb <= lim, f'MemTotal {kb} kB; limit {lim} kB')
    if have('G-DOCKERD', 'dockerd', 'ss_ok'):
        tcp = [v for v in facts.get('tcplisten', []) if re.search(r'dockerd|containerd|docker-proxy', v)]
        add('G-DOCKERD', facts['dockerd'] == ['active'] and not tcp,
            f"docker.service {facts['dockerd'][0]}; docker TCP listeners: {tcp or 'none'}")
    if have('G-DOCKER-RUN', 'dockerrun'):
        add('G-DOCKER-RUN', facts['dockerrun'] == [nonce],
            f"docker run --network none lab/busybox:local echo <nonce> -> {facts['dockerrun'][0]!r}")
    return [out.get(c) or Result(c, NOTRUN, 'not evaluated', 'guest') for c in GUEST_IDS]


FACT_FORMAT = {k: re.compile(v) for k, v in {
    'virtio': r'0x[0-9a-f]{4} \S+', 'pci': r'0x[0-9a-f]{4} 0x[0-9a-f]{4} 0x[0-9a-f]{6}', 'netdev': r'\S+ [01]',
    'defroute4': r'[0-9]+', 'defroute6': r'[0-9]+', 'routeget': r'\S+ .*', 'mount': r'\S+ \S+', 'block': r'\S+ [0-9]+',
    'vport': r'\S+( .*)?', 'envhit': r'[0-9]+ \S+', 'envscan': r'[0-9]+', 'vportscan': r'[0-9]+',
    'memtotal_kb': r'[0-9]+',
    'cpus_online': r'[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*'}.items()}


def parse_facts(text):
    """Probe output -> {key: [values]}. A key with any malformed value is dropped
    entirely, so its checks become NOT RUN rather than being judged on partial data."""
    facts, bad = collections.defaultdict(list), set()
    for line in text.splitlines():
        if line.startswith('F '):
            key, _, val = line[2:].partition(' ')
            val = val.strip()
            if key in FACT_FORMAT and not FACT_FORMAT[key].fullmatch(val):
                bad.add(key)
            facts[key].append(val)
    return {k: v for k, v in facts.items() if k not in bad}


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
    if facts.get('end') != ['1']:
        return None, f'probe incomplete (rc={rc})'
    return facts, nonce


def verify(name, quiet=False):
    """Run all checks; returns (exit code, results). 0 only if every check is PASS."""
    cfg, lock = load_config(), load_lock()
    rec = running(name)
    if not rec:
        results = [Result(c, NOTRUN, 'VM not running', 'host') for c in HOST]
        results += [Result(c, NOTRUN, 'VM not running', 'guest') for c in GUEST_IDS]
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
