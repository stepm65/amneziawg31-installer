#!/usr/bin/env python3
"""Checks who built a release archive (1.23): GitHub Actions of this repository, from the workflow and tag of that release.

    verify-release.py ARCHIVE vX.Y.Z|dev-N [--bundle FILE] [--repo OWNER/NAME]

GitHub signs every release with a certificate that lives ten minutes and names the workflow (build provenance,
Sigstore). The SHA256 file lies next to the archive and can be replaced together with it; this signature cannot.
Checked here, with the Python standard library and openssl only:
  - the certificate comes from the Sigstore authority whose keys are written below;
  - it was given to .github/workflows/release.yml of this repository, started for exactly this tag, on GitHub's machines
    (for a build of the dev branch, 1.26: to dev-build.yml, started by that branch; the signed name carries the number);
  - the signature is made with that certificate and names the SHA256 of this archive;
  - the signing is recorded in the public log (Rekor) while the certificate was valid.
What it does not show: that the person who pushed the tag was the owner. That is what the protection of the account is for.
Exit status: 0 good, 1 the signature is missing or wrong, 3 it could not be fetched.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

ISSUER = 'https://token.actions.githubusercontent.com'
# The trusted root of Sigstore (tuf-repo-cdn.sigstore.dev, trusted_root.json), written here on purpose:
# what is downloaded must not say by itself whom to trust.
AUTHORITIES = [  # (root, intermediate)
    ((
     'MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO/4wCgYIKoZIzj0EAwMwKjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9y'
     'ZTAeFw0yMTEwMDcxMzU2NTlaFw0zMTEwMDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjERMA8GA1UEAxMIc2lnc3RvcmUwdjAQBgcqhkjOPQIB'
     'BgUrgQQAIgNiAAT7XeFT4rb3PQGwS4IajtLk3/OlnpgangaBclYpsYBr5i+4ynB07ceb3LP0OIOZdxexX69c5iVuyJRQ+Hz05yi+UF3uBWAlHpiS5sh0+H2G'
     'HE7SXrk1EC5m1Tr19L9gg92jYzBhMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRYwB5fkUWlZql6zJChkyLQKsXF+jAfBgNV'
     'HSMEGDAWgBRYwB5fkUWlZql6zJChkyLQKsXF+jAKBggqhkjOPQQDAwNpADBmAjEAj1nHeXZp+13NWBNa+EDsDP8G1WWg1tCMWP/WHPqpaVo0jhsweNFZgSs0'
     'eE7wYI4qAjEA2WB9ot98sIkoF3vZYdd3/VtWB5b9TNMea7Ix/stJ5TfcLLeABLE4BNJOsQ4vnBHJ'),
     (
     'MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMwKjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9y'
     'ZTAeFw0yMjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRl'
     'MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV77LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ'
     '4HeIfF3tHSaexLcYpSASr1kS0N/RgBJz/9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYBBQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIB'
     'ADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjpKFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZIzj0EAwMDZwAwZAIwPCsQK4DY'
     'iZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJRnZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsPmygUY7Ii2zbdCdli'
     'iow=')),
]
LOGS = {  # id of the key -> the key
    'wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0=': (
        'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RY'
        'tw=='),
}


DEV = re.compile(r'dev-[1-9][0-9]{0,6}')


class Refused(Exception):
    """The archive must not be installed."""


class Unreachable(Exception):
    """The signature could not be downloaded."""


def openssl(*args, data=None):
    try: return subprocess.run(['openssl', *map(str, args)], input=data, capture_output=True, timeout=30)
    except FileNotFoundError: raise Refused('openssl is not installed') from None


def pem(raw, kind='CERTIFICATE'):
    text = base64.b64encode(raw).decode()
    return (f'-----BEGIN {kind}-----\n' + '\n'.join(text[i:i + 64] for i in range(0, len(text), 64)) + f'\n-----END {kind}-----\n').encode()


def signed(work, key, signature, data):
    (work / 'key').write_bytes(key); (work / 'sig').write_bytes(signature); (work / 'data').write_bytes(data)
    return openssl('dgst', '-sha256', '-verify', work / 'key', '-signature', work / 'sig', work / 'data').returncode == 0


def extension(leaf, number):
    """The text of a Sigstore extension of the certificate: a DER UTF8String under 1.3.6.1.4.1.57264.1.<number>."""
    marker = bytes.fromhex('060a2b0601040183bf3001') + bytes([number])
    at = leaf.find(marker)
    if at < 0 or leaf.find(marker, at + 1) >= 0: raise Refused('unexpected certificate')
    rest = leaf[at + len(marker):]
    if rest[:1] == b'\x01': rest = rest[3:]                                       # "critical"
    for tag in (b'\x04', b'\x0c'):
        if rest[:1] != tag: raise Refused('unexpected certificate')
        size, skip = rest[1], 2
        if size == 0x81: size, skip = rest[2], 3
        elif size > 0x81: raise Refused('unexpected certificate')
        rest = rest[skip:skip + size]
    return rest.decode()


def check(bundle, digest, repo, tag):
    """Raises Refused unless this signature is a good one for the archive with this SHA256."""
    material, envelope = bundle['verificationMaterial'], bundle['dsseEnvelope']
    leaf = base64.b64decode((material.get('certificate') or material['x509CertificateChain']['certificates'][0])['rawBytes'])
    payload = base64.b64decode(envelope['payload'])
    if envelope['payloadType'] != 'application/vnd.in-toto+json' or len(envelope['signatures']) != 1: raise Refused('unexpected signature format')
    signature = base64.b64decode(envelope['signatures'][0]['sig'])
    entry = material['tlogEntries'][0]
    when = int(entry['integratedTime'])
    with tempfile.TemporaryDirectory(prefix='awg31-verify-') as name:
        work = Path(name)
        # The public log: it saw this very signature, and when.
        log = LOGS.get(entry['logId']['keyId'])
        if not log: raise Refused('the signature is not in a known public log')
        body = entry['canonicalizedBody']
        promise = json.dumps({'body': body, 'integratedTime': when, 'logID': base64.b64decode(entry['logId']['keyId']).hex(),
                              'logIndex': int(entry['logIndex'])}, sort_keys=True, separators=(',', ':')).encode()
        if not signed(work, pem(base64.b64decode(log), 'PUBLIC KEY'), base64.b64decode(entry['inclusionPromise']['signedEntryTimestamp']), promise):
            raise Refused('the entry of the public log is not genuine')
        spec = json.loads(base64.b64decode(body))['spec']
        seen = spec['signatures'][0]
        if (spec['payloadHash']['value'] != hashlib.sha256(payload).hexdigest() or base64.b64decode(seen['signature']) != signature
                or b''.join(base64.b64decode(seen['verifier']).split()) != b''.join(pem(leaf).split())): raise Refused('the public log has another signature')
        # The certificate: from the authority, valid at that moment.
        (work / 'leaf').write_bytes(pem(leaf))
        for root, middle in AUTHORITIES:
            (work / 'root').write_bytes(pem(base64.b64decode(root))); (work / 'middle').write_bytes(pem(base64.b64decode(middle)))
            if openssl('verify', '-attime', when, '-purpose', 'any', '-CAfile', work / 'root', '-untrusted', work / 'middle', work / 'leaf').returncode == 0: break
        else: raise Refused('the certificate does not come from the Sigstore authority')
        # Whom it was given to.
        name, ref = ('dev-build', 'refs/heads/dev') if DEV.fullmatch(tag) else ('release', f'refs/tags/{tag}')
        workflow = f'https://github.com/{repo}/.github/workflows/{name}.yml@{ref}'
        wanted = {8: ISSUER, 9: workflow, 11: 'github-hosted', 12: f'https://github.com/{repo}', 14: ref, 18: workflow}
        for number, value in wanted.items():
            if extension(leaf, number) != value: raise Refused(f'it was not built by the {name} workflow of {repo} for {tag}')
        # The signature itself, and what it is about.
        public = openssl('x509', '-in', work / 'leaf', '-noout', '-pubkey').stdout
        kind = envelope['payloadType'].encode()
        if not signed(work, public, signature, b'DSSEv1 %d %s %d %s' % (len(kind), kind, len(payload), payload)): raise Refused('the signature is wrong')
    statement = json.loads(payload)
    if statement.get('predicateType') != 'https://slsa.dev/provenance/v1': raise Refused('unexpected signature format')
    # Every build of dev has the same workflow and branch: its number is in the signed file name, so an older one cannot pass for it.
    names = [s.get('name') for s in statement['subject'] if s.get('digest', {}).get('sha256') == digest]
    if not names or DEV.fullmatch(tag) and f'awg31-console-{tag}.tar.gz' not in names: raise Refused('the signature is for another file')


def download(url):
    headers = {'User-Agent': 'awg31', 'Accept': 'application/octet-stream, application/json'}
    if url.startswith('https://api.github.com/') and os.environ.get('GITHUB_TOKEN'):          # its limit is per address without one
        headers['Authorization'] = 'Bearer ' + os.environ['GITHUB_TOKEN']
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=25) as reply: return json.loads(reply.read(4 << 20))
    except urllib.error.HTTPError as error:
        if error.code == 404: return None
        raise Unreachable(f'GitHub answered {error.code}') from None
    except (OSError, ValueError) as error: raise Unreachable(str(error)[:150]) from None


def bundles(repo, tag, name, digest):
    """The signature lies next to the archive since 1.23; GitHub keeps one for the releases before that."""
    trouble = None
    try:
        page = 'dev-build' if DEV.fullmatch(tag) else tag
        found = download(f'https://github.com/{repo}/releases/download/{page}/{name}.sigstore.json')
        if found: yield found
    except Unreachable as error: trouble = error
    found = download(f'https://api.github.com/repos/{repo}/attestations/sha256:{digest}')
    for item in (found or {}).get('attestations', []):
        if item.get('bundle'): yield item['bundle']
    if trouble: raise trouble


def verify(archive, tag, repo, bundle=None):
    if not (re.fullmatch(r'v\d+\.\d+\.\d+', tag) or DEV.fullmatch(tag)) or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo): raise Refused('invalid version or repository')
    digest = hashlib.sha256(Path(archive).read_bytes()).hexdigest()
    reason = 'this release has no signature'
    given = [json.loads(Path(bundle).read_text())] if bundle else bundles(repo, tag, Path(archive).name, digest)
    for item in given:
        try: return check(item, digest, repo, tag)
        except Refused as error: reason = str(error)
        except (KeyError, IndexError, TypeError, ValueError, AttributeError): reason = 'unexpected signature format'
    raise Refused(reason)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('archive'); parser.add_argument('tag')
    parser.add_argument('--bundle'); parser.add_argument('--repo', default=os.environ.get('AWG31_REPO', 'stepm65/amneziawg31-installer'))
    given = parser.parse_args()
    try: verify(given.archive, given.tag, given.repo, given.bundle)
    except Refused as error:
        print(f'The signature of the release is not accepted: {error}', file=sys.stderr)
        return 1
    except Unreachable as error:
        print(f'The signature of the release could not be downloaded: {error}', file=sys.stderr)
        return 3
    print(f'Signature verified: {given.tag} was built by GitHub Actions of {given.repo}')
    return 0


if __name__ == '__main__': sys.exit(main())
