"""Validate a single explicitly supplied development root before making the ZBI."""
import base64
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

OEM = 'df21a3c09f7954579305f85c64f80cad86f79853ee3a887c1dec95d218df3a37'


def openssl_binary():
    if os.environ.get('OPENSSL'):
        return os.environ['OPENSSL']
    candidates = []
    prefix = os.environ.get('OPENSSL_PREFIX')
    if prefix:
        candidates.append(os.path.join(prefix, 'bin', 'openssl'))
    brew = shutil.which('brew')
    if brew:
        proc = subprocess.run([brew, '--prefix', 'openssl@3'], capture_output=True, text=True)
        if not proc.returncode and proc.stdout.strip():
            candidates.append(os.path.join(proc.stdout.strip(), 'bin', 'openssl'))
    candidates += ['/opt/homebrew/opt/openssl@3/bin/openssl',
                   '/usr/local/opt/openssl@3/bin/openssl',
                   '/opt/homebrew/bin/openssl', '/usr/local/bin/openssl']
    candidates.append(shutil.which('openssl'))
    for candidate in candidates:
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    raise ValueError('No usable OpenSSL binary found')


def openssl(*args, data=b''):
    proc = subprocess.run([openssl_binary(), *args], input=data, capture_output=True)
    if proc.returncode:
        raise ValueError('OpenSSL rejected the public development CA')
    return proc.stdout


def public_root(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as src:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise ValueError('Expected a regular certificate file')
        raw = src.read(8193)
    if len(raw) > 8192:
        raise ValueError('Certificate input exceeds 8192 bytes')
    if raw.lstrip().startswith(b'-----'):
        match = re.fullmatch(rb'\s*-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----\s*', raw)
        if not match:
            raise ValueError('Expected one public PEM certificate only')
        raw = base64.b64decode(b''.join(match[1].split()), validate=True)
    if not 0 < len(raw) <= 4096 or openssl('x509', '-inform', 'DER', '-outform', 'DER', data=raw) != raw:
        raise ValueError('Expected one DER certificate of at most 4096 bytes')
    if hashlib.sha256(raw).hexdigest() == OEM:
        raise ValueError('The system root is managed by key_enable')
    info = openssl('x509', '-inform', 'DER', '-noout', '-ext', 'basicConstraints,keyUsage',
                   '-subject', '-issuer', '-nameopt', 'RFC2253', data=raw)
    names = [line.partition(b'=')[2] for line in info.splitlines()
             if line.startswith((b'subject=', b'issuer='))]
    if (len(names) != 2 or not names[0] or names[0] != names[1] or b'CA:TRUE' not in info
            or b'Certificate Sign' not in info):
        raise ValueError('Expected a self-issued CA with keyCertSign')
    with tempfile.TemporaryDirectory() as tmp:
        cert = Path(tmp) / 'root.pem'
        cert.write_bytes(openssl('x509', '-inform', 'DER', '-outform', 'PEM', data=raw))
        openssl('verify', '-trusted', cert, '-check_ss_sig', '-auth_level', '2', cert)
    return raw
