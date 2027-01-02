#!/usr/bin/env python3
"""2.0: certificates that are already on this server, for the HTTPS of the panel.

  find-certs.py list               one line for each usable pair: certificate, key, days left, names (tab-separated)
  find-certs.py check CERT KEY [HOST]   the days and names of one pair; an error when it cannot be used (for HOST)

Looked through: certbot, acme.sh, /root/cert (other panels) and the pairs named in the sites of Nginx and Apache.
Only reads. Expired, self-signed and locked ones are left out, and so are those whose key belongs to another certificate.
"""
import glob
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = os.environ.get('AWG31_CERT_ROOT', '')           # a folder in place of / (tests)
SAFE = re.compile(r'/[A-Za-z0-9._/@+:-]+')             # what may stand in the site of Nginx
MOST = 6


def tool(*args, data=None):
    try: done = subprocess.run(['openssl', *args], input=data, capture_output=True, timeout=10, check=False, env={**os.environ, 'LC_ALL': 'C'})
    except (OSError, subprocess.SubprocessError): return None
    return done.stdout if done.returncode == 0 else None


def look(cert, key):
    """{'days', 'names'} of a pair, or the word for what is wrong with it."""
    if not (os.path.isfile(cert) and os.path.isfile(key)): return 'missing'
    said = tool('x509', '-in', cert, '-noout', '-enddate', '-subject', '-issuer', '-ext', 'subjectAltName')
    if said is None: return 'unreadable'
    text = said.decode('utf-8', 'replace')
    fields = dict(line.split('=', 1) for line in text.splitlines() if re.match(r'(notAfter|subject|issuer)=', line))
    until = datetime.strptime(' '.join(fields['notAfter'].split()), '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
    left = (until - datetime.now(timezone.utc)).total_seconds()
    if left < 86400: return 'expired'
    public = tool('x509', '-in', cert, '-noout', '-pubkey')
    if public is None or public != tool('pkey', '-in', key, '-passin', 'pass:', '-pubout'): return 'key'
    names = [x.lower() for x in re.findall(r'(?:DNS|IP Address):([A-Za-z0-9*._-]+)', text)]
    if not names:
        found = re.search(r'CN\s*=\s*([A-Za-z0-9*._-]+)', fields.get('subject', ''))
        names = [found[1].lower()] if found else []
    return {'days': int(left // 86400), 'names': list(dict.fromkeys(names)), 'own': fields.get('subject', '').strip() == fields.get('issuer', '').strip()}


def covers(names, host):
    host = host.lower()
    return any(name == host or name.startswith('*.') and '.' in host and host.split('.', 1)[1] == name[2:] for name in names)


def pairs():
    for folder in sorted(glob.glob(ROOT + '/etc/letsencrypt/live/*/')): yield folder + 'fullchain.pem', folder + 'privkey.pem'
    for folder in sorted(glob.glob(ROOT + '/root/.acme.sh/*/')):
        for key in sorted(glob.glob(folder + '*.key')): yield folder + 'fullchain.cer', key
    for folder in sorted(glob.glob(ROOT + '/root/cert/*/') + glob.glob(ROOT + '/root/cert/')): yield folder + 'fullchain.pem', folder + 'privkey.pem'
    places = ('/etc/nginx/nginx.conf', '/etc/nginx/conf.d/*.conf', '/etc/nginx/sites-enabled/*', '/etc/apache2/sites-enabled/*', '/etc/httpd/conf.d/*.conf')
    for file in (f for place in places for f in sorted(glob.glob(ROOT + place))):
        try: text = Path(file).read_text(encoding='utf-8', errors='replace')
        except OSError: continue
        for words in (('ssl_certificate', 'ssl_certificate_key'), ('SSLCertificateFile', 'SSLCertificateKeyFile')):
            # In one server block the certificate and its key stand side by side.
            found = [re.findall(rf'^\s*{word}\s+"?(/[^\s;"]+)', text, re.M) for word in words]
            if len(found[0]) == len(found[1]):
                for cert, key in zip(*found): yield ROOT + cert, ROOT + key


def listed():
    enforcing = os.environ.get('AWG31_SELINUX') == 'yes'
    seen, rows = set(), []
    for cert, key in pairs():
        place = cert[len(ROOT):], key[len(ROOT):]
        # Under SELinux Nginx does not read the home of root.
        if not all(SAFE.fullmatch(x) for x in place) or enforcing and place[0].startswith('/root/'): continue
        mark = (os.path.realpath(cert), os.path.realpath(key))
        if mark in seen: continue
        seen.add(mark)
        about = look(cert, key)
        if isinstance(about, str) or about['own'] or not about['names']: continue
        rows.append((*place, about))
    newest = {}
    for cert, key, about in rows:                       # a copy of the same names: the one that lasts longer
        mark = tuple(sorted(about['names']))
        if mark not in newest or about['days'] > newest[mark][2]['days']: newest[mark] = (cert, key, about)
    return sorted(newest.values(), key=lambda x: -x[2]['days'])[:MOST]


def main(args):
    if args == ['list']:
        for cert, key, about in listed(): print(cert, key, about['days'], ' '.join(about['names'][:8]), sep='\t')
    elif len(args) in (3, 4) and args[0] == 'check':
        about = look(ROOT + args[1], ROOT + args[2])
        if isinstance(about, str): raise SystemExit(about)
        if len(args) == 4 and not covers(about['names'], args[3]) and not about['own']: raise SystemExit('host')
        print(about['days'], ' '.join(about['names'][:8]), sep='\t')
    else: raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
