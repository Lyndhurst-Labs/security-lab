"""Trusted host-side acquisition and the network-less baseline build."""
import gzip
import hashlib
import json
import lzma
import os
import re
import secrets
import shutil
import tarfile
import time
from urllib.parse import unquote

from .core import (DOCKER, GUEST, LOCKFILE, LabError, file_hash, flocked, instance_dir, load_lock, no_symlink,
                   read_json, run, safe_text, sparse_digest, state_dir, write_json)
from .vm import check_vfkit, run_to_exit, vfkit_path

BUILD_TIMEOUT = 1800
BUILD_FILES = ('user-data', 'provision.sh')


def build_lock(wait=True):
    """The one lock for commands that change .lab/baseline, baseline.work or downloads, or clone from
    the baseline. Each command takes it once, in cli.py: flock taken again in the same process on a
    second descriptor would wait for itself."""
    return flocked(state_dir() / 'baseline.lock', wait=wait)


def fetch(url, dest, digest, algo='sha256'):
    """Download over HTTPS to dest unless already present with the pinned digest."""
    dest = no_symlink(dest)
    if dest.is_file() and file_hash(dest, algo) == digest:
        return dest
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    part = no_symlink(dest.with_name(dest.name + '.part'))
    print(f'  fetching {url}', flush=True)
    r = run(['/usr/bin/curl', '-fsSL', '--proto', '=https', '--proto-redir', '=https', '--retry', '3',
             '-o', str(part), url])
    if r.returncode != 0:
        raise LabError(f'download failed: {url}: {r.stderr.strip()}')
    got = file_hash(part, algo)
    if got != digest:
        part.unlink()
        raise LabError(f'{url}: {algo} {got} does not match pinned {digest}')
    os.replace(part, dest)
    return dest


def fetch_unpinned(url, dest):
    """Download over HTTPS with no pinned digest. Only `lock-packages` uses this, for Docker's live
    InRelease and Packages: the resolve VM's apt checks their signature against the pinned key."""
    dest = no_symlink(dest)
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    part = no_symlink(dest.with_name(dest.name + '.part'))
    print(f'  fetching (unpinned) {url}', flush=True)
    r = run(['/usr/bin/curl', '-fsSL', '--proto', '=https', '--proto-redir', '=https', '--retry', '3',
             '-o', str(part), url])
    if r.returncode != 0:
        raise LabError(f'download failed: {url}: {r.stderr.strip()}')
    os.replace(part, dest)
    return dest


DOCKER_KEY = f'{DOCKER}/docker.asc'      # where the resolve VM finds Docker's signing key


def docker_index(lock):
    """(url, media path) of Docker's InRelease and arm64 Packages index. They change whenever Docker
    publishes, so they cannot be pinned and are used only at pin time."""
    dk = lock['docker']
    rels = [f"dists/{dk['suite']}/InRelease", f"dists/{dk['suite']}/{dk['component']}/binary-arm64/Packages"]
    return [(f"{dk['url']}/{rel}", f'{DOCKER}/{rel}') for rel in rels]


def repo_files(lock, with_debs=True):
    """(url, local path, sha256, path inside the package media) for every pinned repo file.
    with_debs=False is the resolve (pin time) set: Docker's signing key instead of the .deb files."""
    dl, out = state_dir('downloads', 'repo'), []
    for r in lock['repos']:
        dists = f"dists/{r['suite']}"
        out.append((f"{r['url']}/{dists}/InRelease", r['inrelease_sha256'], f"{r['name']}/{dists}/InRelease"))
        pk = f'{dists}/main/binary-arm64/Packages.xz'
        out.append((f"{r['url']}/{pk}", r['packages_sha256'], f"{r['name']}/{pk}"))
    if not with_debs:
        out.append((lock['docker']['key_url'], lock['docker']['key_sha256'], DOCKER_KEY))
    base = dict({r['name']: r['url'] for r in lock['repos']}, **{DOCKER: lock['docker']['url']})
    for d in lock['debs'] if with_debs else []:
        out.append((f"{base[d['repo']]}/{d['path']}", d['sha256'], f"{d['repo']}/{d['path']}"))
    return [(u, dl / rel, h, rel) for u, h, rel in out]


def fetch_all(lock, with_debs=True):
    """Everything the build needs, each file checked against image.lock.json."""
    vf = fetch(lock['vfkit']['url'], vfkit_path(lock), lock['vfkit']['sha256'])
    os.chmod(vf, 0o755)
    print(f'  vfkit: {check_vfkit(vf, lock)}')
    img = state_dir('downloads') / lock['image']['url'].rsplit('/', 1)[1]
    fetch(lock['image']['url'], img, lock['image']['sha512'], 'sha512')
    files = repo_files(lock, with_debs)
    for url, path, digest, _ in files:
        fetch(url, path, digest)
    return img, files


def baseline_inputs(lock_bytes, disk_gib):
    h = hashlib.sha256(lock_bytes)
    for name in BUILD_FILES:     # probe.sh is sent at verify time and is not part of the image
        h.update(name.encode() + b'\0' + (GUEST / name).read_bytes())
    h.update(f'disk_gib={disk_gib}'.encode())
    return h.hexdigest()


def check_baseline(cfg, lock_bytes):
    """Baseline metadata, after re-checking the disk and EFI store digests."""
    b = state_dir('baseline')
    meta = read_json(b / 'meta.json')
    if not isinstance(meta, dict) or meta.get('inputs') != baseline_inputs(lock_bytes, cfg['disk_gib']):
        raise LabError('baseline missing or built from different inputs (run: make create)')
    for f in ('disk.raw', 'efi.vars'):
        got = sparse_digest(b / f)
        if got != meta.get(f):
            raise LabError(f'baseline {f} digest {got[:16]}... != recorded {str(meta.get(f))[:16]}... (tampered?)')
    return meta


def media_tar(path, files):
    def world_readable(ti):        # apt's unprivileged _apt user must read the repo
        ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = 0o644, 0, 0, 'root', 'root'
        return ti
    with tarfile.open(path, 'w', format=tarfile.USTAR_FORMAT) as t:
        for _, local, _, rel in files:
            t.add(str(local), arcname=rel, recursive=False, filter=world_readable)


def build_env(mode, nonce, lock):
    """Settings for provision.sh, which sources them with sh. load_lock already restricts every value
    to a narrow character set; quotes and newlines are refused here once more."""
    dk = lock['docker']
    env = {'MODE': mode, 'NONCE': nonce, 'PACKAGES': ' '.join(lock['packages']),
           'REPOS': ' '.join(f"{r['name']}:{r['suite']}" for r in lock['repos']),
           'DOCKER_REPO': f"{DOCKER} {dk['suite']} {dk['component']}", 'DOCKER_KEY': DOCKER_KEY,
           'DOCKER_PACKAGES': ' '.join(f'{n}={v}' for n, v in sorted(dk['packages'].items())),
           'DOCKER_DEBS': ' '.join(f"{DOCKER}/{d['path']}" for d in lock['debs'] if d['repo'] == DOCKER)}
    for k, v in env.items():
        if not re.fullmatch(r'[A-Za-z0-9 ._+~:=/-]*', v):
            raise LabError(f'build.env: refusing {k}={safe_text(v)}')
    return ''.join(f"{k}='{v}'\n" for k, v in env.items())


def seed_iso(work, mode, nonce, lock):
    seed = work / 'seed'
    seed.mkdir()
    for f in BUILD_FILES:
        shutil.copy(GUEST / f, seed / f)
    (seed / 'meta-data').write_text(f'instance-id: lab-build-{nonce}\nlocal-hostname: lab\n')
    (seed / 'build.env').write_text(build_env(mode, nonce, lock))
    r = run(['/usr/bin/hdiutil', 'makehybrid', '-quiet', '-iso', '-joliet', '-default-volume-name',
             'cidata', '-o', str(work / 'seed.iso'), str(seed)])
    if r.returncode != 0:
        raise LabError(f'hdiutil makehybrid failed: {r.stderr.strip()}')


def boot_build(lock, img, files, mode, disk_gib):
    """Boot the pristine image once, with no network device, to provision or resolve."""
    work = state_dir('baseline.work')
    shutil.rmtree(work)
    work = state_dir('baseline.work')
    nonce = secrets.token_hex(8)
    print(f'  extracting {img.name}', flush=True)
    r = run(['/usr/bin/tar', '-xJf', str(img), '-C', str(work), 'disk.raw'])
    disk = no_symlink(work / 'disk.raw')
    if r.returncode != 0 or not disk.is_file():
        raise LabError(f'cannot extract disk.raw from {img.name}: {r.stderr.strip()}')
    os.truncate(disk, disk_gib << 30)
    seed_iso(work, mode, nonce, lock)
    media_tar(work / 'pkgs.tar', files)
    argv = [str(vfkit_path(lock)), '--cpus', '2', '--memory', '2048',
            '--bootloader', f'efi,variable-store={work / "efi.vars"},create',
            '--device', f'virtio-blk,path={disk}',
            '--device', f'virtio-blk,path={work / "seed.iso"},deviceId=labseed',
            '--device', f'virtio-blk,path={work / "pkgs.tar"},deviceId=labpkgs',
            '--device', f'virtio-serial,logFilePath={work / "console.log"}', '--device', 'virtio-rng']
    print(f'  booting build VM ({mode}, no network device); console log: {work / "console.log"}', flush=True)
    t0 = time.time()
    rc = run_to_exit(argv, work, work / 'vfkit.log', BUILD_TIMEOUT)
    console = (work / 'console.log').read_text(errors='replace')
    ok = f'LAB-{mode.upper()}-OK {nonce}' in console
    print(f'  build VM exited rc={rc} after {time.time() - t0:.0f}s, success marker: {"yes" if ok else "no"}')
    if rc != 0 or not ok:
        raise LabError(f'{mode} failed (vfkit rc={rc}, marker={ok}); see {work / "console.log"}')
    return work, console


def ensure_baseline(cfg, lock_bytes):
    """Baseline metadata, building the baseline first if needed. The caller holds build_lock().

    `lock_bytes` is the one snapshot of image.lock.json this works from: the recorded inputs digest is
    computed from it and the build fetches exactly what it pins. The file is not read again."""
    lock = load_lock(data=lock_bytes)
    if not lock['debs']:
        raise LabError('image.lock.json has no package closure (run: bin/lab lock-packages)')
    try:
        return check_baseline(cfg, lock_bytes)
    except LabError as e:
        print(f'baseline: rebuilding ({e})')
    return build_baseline(cfg, lock_bytes, lock)


def build_baseline(cfg, lock_bytes, lock):
    img, files = fetch_all(lock)
    work, _ = boot_build(lock, img, files, 'provision', cfg['disk_gib'])
    b = state_dir('baseline')
    for f in list(b.iterdir()):
        no_symlink(f).unlink()
    meta = {'inputs': baseline_inputs(lock_bytes, cfg['disk_gib']), 'disk_gib': cfg['disk_gib'],
            'built': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'digest': 'lab-sparse-sha256-v1'}
    for f in ('disk.raw', 'efi.vars'):
        os.replace(no_symlink(work / f), b / f)
        os.chmod(b / f, 0o444)
        meta[f] = sparse_digest(b / f)
    os.replace(work / 'console.log', b / 'provision.log')
    write_json(b / 'meta.json', meta, 0o444)
    shutil.rmtree(work)
    print(f"baseline: built, disk digest {meta['disk.raw'][:16]}...")
    return meta


def record_origin(d, meta):
    """Remember which baseline an instance's disk was cloned from."""
    write_json(d / 'baseline.json', {'disk.raw': meta['disk.raw'], 'built': meta.get('built')})


def instance_origin(name, meta):
    """(digest the instance was cloned from or None, whether that is the current baseline)."""
    rec = read_json(instance_dir(name) / 'baseline.json')
    got = rec.get('disk.raw') if isinstance(rec, dict) else None
    return got, bool(got) and got == (meta or {}).get('disk.raw')


def packages_index(path):
    """Filename -> stanza of a Packages index (Packages.xz, Packages.gz or uncompressed Packages)."""
    opener = {'.xz': lzma.open, '.gz': gzip.open}.get(path.suffix, open)
    with opener(path, 'rb') as f:
        text = f.read().decode('utf-8', 'replace')
    out, stanza = {}, {}
    for line in text.split('\n') + ['']:
        if not line:
            if 'Filename' in stanza:
                out[stanza['Filename']] = stanza
            stanza = {}
        elif not line[0].isspace() and ': ' in line:
            k, v = line.split(': ', 1)
            stanza[k] = v
    return out


URI_RE = re.compile(r"LAB-URI '?file:/var/lib/lab-repo/([a-z-]+)/((?:pool|dists/[a-z]+/pool)/\S+?\.deb)'?\s")


def pin_debs(console, files, lock):
    """The .deb entries for the lock: each URI apt printed in the resolve VM, looked up in the
    Packages index the host gave that VM. Docker packages must be exactly the pinned versions."""
    idx = {rel.split('/', 1)[0]: packages_index(p) for _, p, _, rel in files if '/binary-arm64/Packages' in rel}
    debs, docker = [], {}
    for m in URI_RE.finditer(console):
        repo, path = m.group(1), unquote(m.group(2))
        st = idx.get(repo, {}).get(path)
        if not st:
            raise LabError(f'{safe_text(repo)}/{safe_text(path)} not found in the Packages index given to the VM')
        size = st.get('Size', '')     # malformed values are left for load_lock to refuse
        debs.append({'repo': repo, 'path': path, 'sha256': st.get('SHA256'),
                     'size': int(size) if size.isdigit() else None})
        if repo == DOCKER:
            docker[st.get('Package')] = st.get('Version')
    if not debs:
        raise LabError('no package URIs in resolve output')
    if docker != lock['docker']['packages']:
        raise LabError(f"resolved Docker packages {safe_text(docker)} are not the pinned {lock['docker']['packages']}")
    return sorted(debs, key=lambda d: d['path'])


def lock_packages():
    """Maintainer step: resolve the .deb closure in a network-less VM and pin it. The caller holds
    build_lock().

    Docker's InRelease and Packages are fetched live (unpinned). apt in the resolve VM checks them
    against Docker's pinned key; the .deb hashes are then taken from that same Packages file."""
    lock = load_lock()
    img, files = fetch_all(lock, with_debs=False)
    dl = state_dir('downloads', 'unpinned')
    for url, rel in docker_index(lock):
        files.append((url, fetch_unpinned(url, dl / rel), None, rel))
    work, console = boot_build(lock, img, files, 'resolve', 8)
    lock['debs'] = pin_debs(console, files, lock)
    tmp = no_symlink(LOCKFILE.with_name(f'.{LOCKFILE.name}.tmp'))
    tmp.write_text(json.dumps(lock, indent=2) + '\n')
    try:
        load_lock(tmp)
    except LabError:
        tmp.unlink()
        raise
    os.replace(tmp, LOCKFILE)
    shutil.rmtree(work)
    print(f"pinned {len(lock['debs'])} packages in {LOCKFILE.name}")
