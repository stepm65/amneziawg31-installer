#!/usr/bin/env python3
"""Snapshots of the installed console, taken before every update, and the rollback to one.

  awg31-snapshot.py create --reason upgrade [--to 0.16.1]   print the new snapshot's path
  awg31-snapshot.py list [--json]
  awg31-snapshot.py restore NAME|latest [--no-snapshot]

A snapshot holds the program: the panel without its virtualenv, the controller,
the helper, the menu, the scripts, the sudo rules and the static systemd units.
The databases and server configurations are copied next to it as recovery
material, but a rollback does not put them back: clients made after the update
stay, and a newer schema only has columns the older code does not read.
The panel's own unit (its port) is left as it is.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(os.environ.get('AWG31_SNAPSHOT_ROOT', '/'))
BACKUPS = ROOT / 'var/backups'
PREFIX = 'awg31-upgrade.'
KEEP = 5                     # snapshots kept unless the administrator chose another number (0.38)
KEEP_RANGE = (1, 20)
KEEP_FILE = ROOT / 'var/lib/awg31-panel/snapshots.json'


def keep_count():
    try: n = int(json.loads(KEEP_FILE.read_text()).get('keep', KEEP))
    except (OSError, ValueError, TypeError, AttributeError): return KEEP
    return min(max(n, KEEP_RANGE[0]), KEEP_RANGE[1])


def set_keep(n):
    """How many snapshots to keep; the extra ones go at the next update, not now."""
    if not KEEP_RANGE[0] <= n <= KEEP_RANGE[1]:
        raise SystemExit(f'Keep between {KEEP_RANGE[0]} and {KEEP_RANGE[1]} snapshots')
    KEEP_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = KEEP_FILE.with_name('.snapshots.json.tmp')
    tmp.write_text(json.dumps({'keep': n}) + '\n')
    os.replace(tmp, KEEP_FILE)
    return n
APP = 'opt/awg31-panel'
FILES = ('usr/local/sbin/awg31ctl', 'usr/local/sbin/awg31mgr', 'usr/local/sbin/awg31admin.py', 'usr/local/sbin/awg31dns.py',
         'usr/local/sbin/awg31helper', 'usr/local/bin/awg31',
         'etc/sudoers.d/awg31-panel', 'etc/sudoers.d/awg31-bot', 'etc/logrotate.d/awg31-panel')
DIRS = ('usr/local/libexec/awg31',)
UNIT_DIR = 'etc/systemd/system'
UNIT_RE = re.compile(r'^awg31-[a-z-]+\.(service|timer)$')
SKIP_UNITS = {'awg31-panel.service'}          # generated at installation: it carries the port
ALLOWED = (APP + '/', *(f + '' for f in FILES), *(d + '/' for d in DIRS), UNIT_DIR + '/awg31-')
NAME_RE = re.compile(r'^awg31-upgrade\.[A-Za-z0-9_.-]{4,64}$')


def say(text):
    print(f'[AWG31 rollback] {text}', flush=True)


def installed_version():
    try:
        text = (ROOT / APP / 'VERSION').read_text().strip()
    except OSError:
        return ''
    return text if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', text) else ''


def installed_build():
    """dev-57 for a build of the dev branch (1.26), nothing for a release."""
    try: found = re.match(r'(dev-[1-9][0-9]{0,6})(?:\s|$)', (ROOT / APP / 'BUILD').read_text())
    except OSError: return ''
    return found.group(1) if found else ''


def code_members():
    """Relative paths of everything that belongs to the program."""
    out = []
    app = ROOT / APP
    if app.is_dir():
        for path in sorted(app.rglob('*')):
            rel = path.relative_to(app)
            if rel.parts[0].startswith('.venv') or '__pycache__' in rel.parts or path.is_dir():
                continue
            out.append(str(Path(APP) / rel))
    for name in FILES:
        if (ROOT / name).is_file():
            out.append(name)
    for name in DIRS:
        base = ROOT / name
        if base.is_dir():
            out.extend(str(p.relative_to(ROOT)) for p in sorted(base.rglob('*'))
                       if p.is_file() and '__pycache__' not in p.parts)
    units = ROOT / UNIT_DIR
    if units.is_dir():
        out.extend(f'{UNIT_DIR}/{p.name}' for p in sorted(units.iterdir())
                   if UNIT_RE.match(p.name) and p.name not in SKIP_UNITS and p.is_file())
    return out


def snapshots():
    """Every snapshot directory, newest first; those without a manifest are older recovery copies."""
    found = []
    if not BACKUPS.is_dir():
        return found
    for path in BACKUPS.iterdir():
        if not path.is_dir() or not NAME_RE.match(path.name):
            continue
        manifest = {}
        try:
            manifest = json.loads((path / 'manifest.json').read_text())
        except (OSError, ValueError):
            pass
        usable = bool(manifest.get('format') == 1 and (path / 'code.tar').is_file() and manifest.get('version'))
        created = manifest.get('created') or datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(timespec='seconds')
        found.append({'name': path.name, 'version': manifest.get('version', ''), 'to': manifest.get('to', ''),
                      'build': manifest.get('build', ''), 'reason': manifest.get('reason', ''), 'created': created, 'usable': usable})
    found.sort(key=lambda item: (item['created'], item['name']), reverse=True)
    return found


def prune(keep=None, protect=()):
    keep = keep_count() if keep is None else keep
    for item in snapshots()[keep:]:
        if item['name'] in protect:
            continue
        shutil.rmtree(BACKUPS / item['name'], ignore_errors=True)


TRASH = '.awg31-deleting.'


def remove_later(path):
    """Delete a directory in a detached, low-priority process: an old snapshot can hold tens of
    thousands of files, and the panel must not wait for them (0.32.2)."""
    subprocess.Popen([sys.executable, '-c', 'import os,shutil,sys; os.nice(19); shutil.rmtree(sys.argv[1], ignore_errors=True)',
                      str(path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, close_fds=True)


def sweep():
    """Snapshots whose removal was interrupted (a reboot) are removed now."""
    if BACKUPS.is_dir():
        for path in BACKUPS.iterdir():
            if path.name.startswith(TRASH) and path.is_dir() and not path.is_symlink():
                remove_later(path)


def delete(name, background=False):
    """Remove one snapshot (the administrator decides which ones are no longer needed).
    The directory is renamed at once, so it is gone from the list, and removed after that;
    with background=True the removal runs on after this returns."""
    if not NAME_RE.match(name):
        raise SystemExit('Invalid snapshot name')
    path = BACKUPS / name
    if not path.is_dir() or path.is_symlink() or not any(item['name'] == name for item in snapshots()):
        raise SystemExit('No such snapshot')
    trash = BACKUPS / f'{TRASH}{name[len(PREFIX):]}.{os.getpid()}'
    path.rename(trash)
    audit('snapshot_deleted', name)
    if background:
        remove_later(trash)
    else:
        shutil.rmtree(trash, ignore_errors=True)
    return name


def create(reason, to='', protect=()):
    BACKUPS.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    target = Path(tempfile.mkdtemp(prefix=f'{PREFIX}{stamp}-', dir=BACKUPS))
    target.chmod(0o700)
    members = code_members()
    with tarfile.open(target / 'code.tar', 'w') as archive:
        for rel in members:
            archive.add(str(ROOT / rel), arcname=rel, recursive=False)
    (target / 'code.tar').chmod(0o600)
    # Recovery material, as before: the databases and the server configurations.
    base = ROOT / 'var/lib/awg31-panel'
    for source in [base / 'state.sqlite3', base / 'owners.sqlite3', *sorted((base / 'servers').glob('awg*.sqlite3'))]:
        if source.is_file():
            dest = target / 'databases' / source.name
            dest.parent.mkdir(exist_ok=True)
            with sqlite3.connect(source) as src, sqlite3.connect(dest) as dst:
                src.backup(dst)
            dest.chmod(0o600)
    for source in sorted((ROOT / 'etc/amnezia/amneziawg').glob('awg*.conf')):
        dest = target / 'configs' / source.name
        dest.parent.mkdir(exist_ok=True)
        shutil.copy2(source, dest)
        dest.chmod(0o600)
    manifest = {'format': 1, 'version': installed_version(), 'build': installed_build(), 'to': to, 'reason': reason,
                'created': datetime.now(timezone.utc).isoformat(timespec='microseconds'), 'files': len(members)}
    (target / 'manifest.json').write_text(json.dumps(manifest, indent=1) + '\n')
    prune(protect={target.name, *protect})
    return target


def safe_members(archive):
    for member in archive.getmembers():
        name = member.name
        if (name.startswith('/') or '..' in Path(name).parts or not (member.isfile() or member.isdir())
                or not any(name == prefix or name.startswith(prefix) for prefix in ALLOWED)):
            raise SystemExit(f'Refusing a snapshot with an unexpected entry: {name!r}')
    return archive.getmembers()


def panel_port():
    try:
        unit = (ROOT / UNIT_DIR / 'awg31-panel.service').read_text()
    except OSError:
        return 0
    found = re.findall(r'--port\s+([0-9]+)', unit)
    return int(found[-1]) if found else 0


def panel_healthy(seconds=60):
    port = panel_port()
    if not port:
        return False
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=4) as reply:
                if reply.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(1)
    return False


def systemctl(*args):
    if ROOT != Path('/'):
        return 0
    return subprocess.run(['systemctl', *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def audit(event, target):
    # awg31mgr runs "delete" while it holds its lock and writes the audit entry itself: asking it here
    # would wait 30 seconds for that lock for every snapshot (0.37.1).
    if ROOT != Path('/') or os.environ.get('AWG31_SNAPSHOT_NO_AUDIT') == '1':
        return
    try:
        subprocess.run(['/usr/local/sbin/awg31mgr', 'audit'], input=json.dumps({'event': event, 'target': target}),
                       text=True, capture_output=True, timeout=30)
    except Exception:
        pass


def health_check():
    """1.28: the program that compares before and after. Loaded now: the version put back may not have it."""
    import importlib.util
    path = Path(__file__).resolve().with_name('update-health.py')
    if ROOT != Path('/') or not path.is_file(): return None
    try:
        spec = importlib.util.spec_from_file_location('awg31_update_health', path)
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        module.before()
        return module
    except Exception as exc:
        say(f'The state before the rollback could not be read: {exc}')
        return None


def compare_after(health, wanted):
    if not health: return
    try: health.report(health.after(archive=wanted, action='rollback'))
    except (Exception, SystemExit) as exc: say(f'The comparison did not work: {exc}')


def restore(name, take_snapshot=True):
    items = snapshots()
    if name == 'latest':
        usable = [item for item in items if item['usable']]
        if not usable:
            raise SystemExit('There is no snapshot to roll back to. Snapshots are taken by updates made with version 0.16 or newer.')
        name = usable[0]['name']
    if not NAME_RE.match(name):
        raise SystemExit(f'Invalid snapshot name: {name}')
    item = next((x for x in items if x['name'] == name), None)
    if not item:
        raise SystemExit(f'No such snapshot: {name}')
    if not item['usable']:
        raise SystemExit(f'{name} was made by an older version and holds only part of the program; it cannot be restored automatically.')
    source = BACKUPS / name
    before = installed_version()
    with tarfile.open(source / 'code.tar') as archive:
        members = safe_members(archive)
        staging = Path(tempfile.mkdtemp(prefix='awg31-rollback.'))
        try:
            archive.extractall(staging, members=members)
            for sudoers in ('etc/sudoers.d/awg31-panel', 'etc/sudoers.d/awg31-bot'):
                path = staging / sudoers
                if path.is_file() and ROOT == Path('/') and shutil.which('visudo'):
                    check = subprocess.run(['visudo', '-cqf', str(path)], capture_output=True, text=True)
                    if check.returncode != 0:
                        raise SystemExit(f'The sudo rule in the snapshot is invalid: {check.stderr.strip()}')
            undo = create(f'before rollback to {item["version"]}', item['version'], protect=(name,)) if take_snapshot else None
            if undo:
                say(f'The current state is saved too: {undo.name} (sudo awg31 rollback {undo.name} returns to it)')
            health = health_check() if undo else None
            wanted = {m.name: hashlib.sha256((staging / m.name).read_bytes()).hexdigest() for m in members if m.isfile() and Path(m.name).name not in health.FITTED} if health else {}
            say(f'Restoring {item["version"]} from {name}')
            try:
                replace_program(members, staging)
            except Exception:
                if undo:
                    say(f'Restoring failed; returning to {undo.name}')
                    restore(undo.name, take_snapshot=False)
                raise
        finally:
            shutil.rmtree(staging, ignore_errors=True)
    finish(item, before, undo)
    compare_after(health, wanted)
    return item['version']


def replace_program(members, staging):
    # The program is replaced as a whole: files a newer version added are removed.
    firewall = 'usr/local/libexec/awg31/scripts/awg31-firewall.py'
    if ROOT == Path('/') and (ROOT / firewall).is_file():
        if (ROOT / 'run/awg31-firewall-pending.json').exists() or (ROOT / 'etc/awg31-panel/firewall-trial.json').exists():
            raise SystemExit('Confirm or revert temporary firewall rules before rolling back the panel.')
        state = ROOT / 'etc/awg31-panel/firewall.json'
        older = staging / firewall
        if (state.exists() and json.loads(state.read_text()).get('tool') in ('ufw', 'firewalld')
                and not older.with_name('awg31native.py').is_file()):
            raise SystemExit('This snapshot cannot manage native firewall rules. Review them before downgrading.')
        # A pre-1.8 helper treats any firewall.json as consent for ALL servers and TCP 80.
        if (state.exists() and 'interfaces' in json.loads(state.read_text()) and older.is_file()
                and 'def web_plan(' not in older.read_text()):
            # Keep current access. An older sync must neither widen permissions nor remove
            # the HTTPS rule the administrator may be relying on for the rollback.
            raise SystemExit('This snapshot cannot preserve scoped firewall rules. Review them from the console before downgrading.')
    if (ROOT == Path('/') and (ROOT / firewall).is_file()
            and (ROOT / 'etc/awg31-panel/firewall.json').exists()
            and not any(m.name == firewall for m in members)):
        say('Removing AWG31-managed INPUT rules before returning to a version without firewall support')
        subprocess.run([sys.executable, str(ROOT / firewall), 'remove'], check=True)
    if ROOT == Path('/') and not any(m.name == 'usr/local/sbin/awg31dns.py' for m in members):
        # 1.26: a version that does not know the DNS of the clients cannot stop it either: they go back to their usual DNS.
        subprocess.run(['systemctl', 'disable', '--now', 'awg31-dns.service'], capture_output=True, check=False)
        for name in ('usr/local/sbin/awg31dns.py', 'etc/systemd/system/awg31-dns.service'): (ROOT / name).unlink(missing_ok=True)
    app = ROOT / APP
    if app.is_dir():
        for entry in app.iterdir():
            if entry.name == '.venv':
                continue
            shutil.rmtree(entry) if entry.is_dir() and not entry.is_symlink() else entry.unlink()
    for rel in DIRS:
        shutil.rmtree(ROOT / rel, ignore_errors=True)
    saved_units = {Path(m.name).name for m in members if m.name.startswith(UNIT_DIR + '/')}
    units = ROOT / UNIT_DIR
    if units.is_dir():
        for unit in units.iterdir():
            if UNIT_RE.match(unit.name) and unit.name not in SKIP_UNITS and unit.name not in saved_units:
                systemctl('disable', '--now', unit.name)
                unit.unlink()
    for member in members:
        if not member.isfile():
            continue
        src, dst = staging / member.name, ROOT / member.name
        dst.parent.mkdir(parents=True, exist_ok=True)
        # Snapshots store files, not directories. The upgrade runner uses umask
        # 077, so recreate the same traversable UI directories as the installer.
        if dst.parent.parent == app and dst.parent.name in ('locales', 'webparts', 'fonts'):
            dst.parent.chmod(0o755)
        tmp = dst.with_name('.' + dst.name + '.awg31-new')
        shutil.copyfile(src, tmp)
        os.chmod(tmp, member.mode & 0o7777)
        if ROOT == Path('/'):
            os.chown(tmp, member.uid, member.gid)
        os.replace(tmp, dst)


def finish(item, before, undo):
    """Start the restored program; if the panel does not come up, go back to where we were."""
    systemctl('daemon-reload')
    systemctl('restart', 'awg31-helper.service')
    systemctl('restart', 'awg31-panel.service')
    if systemctl('is-enabled', '--quiet', 'awg31-bot.service') == 0:
        systemctl('restart', 'awg31-bot.service')
    if (ROOT / UNIT_DIR / 'awg31-network.service').exists():
        systemctl('enable', 'awg31-network.service')
        systemctl('restart', 'awg31-network.service')
    for timer in ('awg31-sampler.timer', 'awg31-kernel-check.timer'):
        if (ROOT / UNIT_DIR / timer).exists():
            systemctl('enable', '--now', timer)
    if ROOT == Path('/') and not panel_healthy():
        say('The panel did not start with the restored version')
        if undo:
            say(f'Returning to the state before the rollback ({undo.name})')
            restore(undo.name, take_snapshot=False)
        audit('panel_update_failed', f'rollback to {item["version"]}')
        raise SystemExit(1)
    audit('panel_rolled_back', f'{before or "?"} → {item["version"]}')
    say(f'Rolled back: {before or "?"} → {item["version"]}. VPN interfaces, keys and clients were not touched.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = parser.add_subparsers(dest='command', required=True)
    c = sub.add_parser('create')
    c.add_argument('--reason', default='manual')
    c.add_argument('--to', default='')
    l = sub.add_parser('list')
    l.add_argument('--json', action='store_true')
    r = sub.add_parser('restore')
    r.add_argument('name')
    r.add_argument('--no-snapshot', action='store_true')
    d = sub.add_parser('delete')
    d.add_argument('name')
    d.add_argument('--background', action='store_true')
    k = sub.add_parser('keep', help='show or set how many snapshots are kept')
    k.add_argument('count', nargs='?', type=int)
    args = parser.parse_args(argv)
    if ROOT == Path('/') and os.geteuid() != 0:
        raise SystemExit('Run as root')
    if args.command == 'create':
        print(create(args.reason, args.to))
    elif args.command == 'list':
        items = snapshots()
        if args.json:
            print(json.dumps(items))
        elif not items:
            print('No snapshots yet: one is taken before every update.')
        else:
            for item in items:
                label = f'v{item["version"]}' if item['version'] else 'older copy (partial)'
                why = f'before the update to {item["to"]}' if item['reason'] == 'upgrade' and item['to'] else item['reason']
                print(f'{item["name"]:52} {item["created"]:26} {label:12} {why}')
    elif args.command == 'keep':
        print(json.dumps({'keep': set_keep(args.count) if args.count is not None else keep_count(), 'default': KEEP,
                          'range': list(KEEP_RANGE)}))
    elif args.command == 'delete':
        sweep()
        print(f'Deleted {delete(args.name, background=args.background)}')
    else:
        restore(args.name, take_snapshot=not args.no_snapshot)


if __name__ == '__main__':
    sys.exit(main())
