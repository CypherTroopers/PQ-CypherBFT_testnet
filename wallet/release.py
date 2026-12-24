#!/usr/bin/env python3
"""Package or verify one static PQ Wallet release using OpenSSL ML-DSA-87."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

STATIC = {'index.html', 'wallet.css', 'wallet.js', 'manrope.woff2', 'mark.png', 'notices.txt'}
PUBLIC = 'release-public.pem'
MANIFEST = 'release.json'
SIGNATURE = 'release.sig'
ORIGIN = 'https://wallet.funoncypherium.org/'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def content(directory, name):
    path = directory / name
    require(not path.is_symlink() and path.is_file(), f'Expected a regular {name}')
    return path.read_bytes()


def openssl(*args, data=None):
    return subprocess.run(['openssl', *args], input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True).stdout


def fingerprint(public):
    return hashlib.sha256(public).hexdigest()


def assets(directory):
    app = content(directory, 'wallet.js')
    workers = set(re.findall(rb'signer-[a-f0-9]{16}\.js', app))
    require(len(workers) == 1, 'Expected one active signing worker')
    worker = workers.pop().decode('ascii')
    actual = hashlib.sha256(content(directory, worker)).hexdigest()[:16]
    require(worker == f'signer-{actual}.js', 'Worker filename does not match its bytes')
    require(b'https://rpc.funoncypherium.org/' in app and b'http://127.0.0.1:' not in app,
            'Local trial builds cannot be released')
    return STATIC | {worker}


def manifest(directory):
    files = {}
    for name in sorted(assets(directory) | {PUBLIC}):
        body = content(directory, name)
        files[name] = {'size': len(body), 'sha384': hashlib.sha384(body).hexdigest()}
    record = {'format': 'bft-wallet-v1', 'origin': ORIGIN, 'chainId': 1616666,
              'algorithm': 'ML-DSA-87', 'files': files}
    return (json.dumps(record, sort_keys=True, indent=2) + '\n').encode('ascii')


def verify(directory, pin):
    require(re.fullmatch('[a-f0-9]{64}', pin) is not None, 'Supply a trusted SHA-256 pin')
    public = content(directory, PUBLIC)
    require(fingerprint(public) == pin, 'Release public key differs from the trusted pin')
    signed = content(directory, MANIFEST)
    signature = content(directory, SIGNATURE)
    require(len(signature) == 4627, 'Unexpected signature length')
    require(b'ML-DSA-87' in openssl('pkey', '-pubin', '-text', '-noout', data=public),
            'Expected an ML-DSA-87 release public key')
    openssl('pkeyutl', '-verify', '-pubin', '-inkey', str(directory / PUBLIC), '-rawin',
            '-in', str(directory / MANIFEST), '-sigfile', str(directory / SIGNATURE))
    require({p.name for p in directory.iterdir()} == assets(directory) | {PUBLIC, SIGNATURE, MANIFEST},
            'Unexpected files in the release directory')
    require(manifest(directory) == signed, 'Release contents differ from the signed manifest')
    print('Verified ML-DSA-87 release and all file digests')
    print('SHA-256 of release-public.pem:', pin)


def package(source, output):
    # One fresh signing identity per release. Supply its public pin to verifiers
    # independently. No private key file, command-line argument or build variable.
    require(not output.exists() and not output.is_symlink(), 'Choose a new output directory')
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / 'release'
        stage.mkdir(mode=0o700)
        for name in assets(source):
            (stage / name).write_bytes(content(source, name))
        # Unsigned local builds leave the public release notice hidden.
        html = content(stage, 'index.html')
        marker = b'<p class="release-note" hidden>'
        require(html.count(marker) == 1, 'Expected one release notice')
        (stage / 'index.html').write_bytes(html.replace(marker, b'<p class="release-note">'))
        private = openssl('genpkey', '-algorithm', 'ML-DSA-87')
        try:
            public = openssl('pkey', '-pubout', data=private)
            (stage / PUBLIC).write_bytes(public)
            (stage / MANIFEST).write_bytes(manifest(stage))
            signature = openssl('pkeyutl', '-sign', '-inkey', '/dev/stdin', '-rawin',
                                '-in', str(stage / MANIFEST), data=private)
        finally:
            del private
        (stage / SIGNATURE).write_bytes(signature)
        verify(stage, fingerprint(public))
        stage.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    pack = sub.add_parser('package')
    pack.add_argument('source', type=Path)
    pack.add_argument('output', type=Path)
    check = sub.add_parser('verify')
    check.add_argument('directory', type=Path)
    check.add_argument('pin')
    args = parser.parse_args()
    if args.command == 'package':
        package(args.source, args.output)
    else:
        verify(args.directory, args.pin)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f'Release check failed. {exc}')
