"""1.22.1, on an installed server: a backup with a foreign command is restored without running it (run as root)."""
import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

TOOL = '/usr/local/libexec/awg31/scripts/restore-backup.py'
MARK = Path('/root/awg31-forged-backup-ran')
spec = importlib.util.spec_from_file_location('restore', TOOL)
restore = importlib.util.module_from_spec(spec)
spec.loader.exec_module(restore)
manifest, files = restore.validate(sys.argv[1])
files.pop('manifest.json')
for name in files:
    if name.endswith('.conf'): files[name] = files[name].replace(b'[Interface]\n', f'[Interface]\nPostUp = touch {MARK}\n'.encode(), 1)
manifest['files'] = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
files['manifest.json'] = json.dumps(manifest).encode()
forged = 'awg31-20261223T101112Z-00000f0f0f.tar.gz'
with tarfile.open(restore.BACKUP_DIR / forged, 'w:gz') as out:
    for name, data in files.items():
        info = tarfile.TarInfo(name); info.size = len(data); out.addfile(info, io.BytesIO(data))
subprocess.run([sys.executable, TOOL, '--apply', forged], check=True, stdout=subprocess.DEVNULL)
subprocess.run(['systemctl', 'restart', 'awg-quick@awg0'], check=True)
assert not MARK.exists(), 'a command from a backup was run'
assert str(MARK) not in Path('/etc/amnezia/amneziawg/awg0.conf').read_text()
(restore.BACKUP_DIR / forged).unlink()
