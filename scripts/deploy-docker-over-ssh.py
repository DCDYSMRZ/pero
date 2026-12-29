#!/usr/bin/env python3
"""Stream one verified build to the locked release manager, or operate on its snapshots."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

ARCHIVE = 'pero-user-center-linux-amd64.tar.gz'
HERE = Path(__file__).resolve().parent


def package(release):
    paths = (ARCHIVE, 'pero-image.env', 'pero/compose.yaml')
    archive = release / ARCHIVE
    checksums = (release / (ARCHIVE + '.sha256')).read_text().splitlines()
    if len(checksums) != len(paths):
        raise ValueError
    for name, line in zip(paths, checksums):
        if not re.fullmatch(r'[0-9a-f]{64}  ' + re.escape(name), line):
            raise ValueError
    env, compose = [(release / p).read_bytes() for p in paths[1:]]
    for data, line in zip((env, compose), checksums[1:]):
        if hashlib.sha256(data).hexdigest() != line[:64]:
            raise ValueError
    if not re.fullmatch(rb'PERO_IMAGE_TAG=git-[0-9a-f]{12,40}\n', env):
        raise ValueError
    if compose != (HERE.parent / 'deploy/pero/compose.yaml').read_bytes():
        raise ValueError
    if not archive.is_file() or archive.is_symlink():
        raise ValueError
    return {'env': env.decode(), 'compose': compose.decode(), 'sha256': checksums[0][:64]}


def deploy(action, release):
    host = os.environ['PERO_SSH_HOST']
    user = os.environ['PERO_SSH_USER']
    directory = os.environ['PERO_DEPLOY_DIR']
    key = os.environ.pop('PERO_SSH_PRIVATE_KEY')
    known_hosts = os.environ.pop('PERO_SSH_KNOWN_HOSTS')
    if not all((host, user, key, known_hosts)) or not directory.startswith('/'):
        raise ValueError
    payload = package(release) if release else {}
    remote = shlex.join(['python3', '-I', '-c', (HERE / 'release-manager.py').read_text(),
                         directory, action, json.dumps(payload)])
    with tempfile.TemporaryDirectory() as temporary:
        key_file = Path(temporary) / 'key'
        key_file.write_text(key.rstrip('\n') + '\n')
        known_hosts_file = Path(temporary) / 'known_hosts'
        known_hosts_file.write_text(known_hosts.rstrip('\n') + '\n')
        ssh = [
            'ssh', '-T', '-F', '/dev/null', '-l', user,
            '-p', os.environ.get('PERO_SSH_PORT') or '22', '-i', str(key_file),
            '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={known_hosts_file}',
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=15',
            '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=4',
            '--', host, remote,
        ]
        with (release / ARCHIVE if release else Path(os.devnull)).open('rb') as stream:
            subprocess.run(ssh, stdin=stream, timeout=635, check=True, stderr=subprocess.DEVNULL)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('release', type=Path, nargs='?')
    for mode in ('check', 'rollback', 'resume'):
        group.add_argument('--' + mode, action='store_const', dest='action', const=mode)
    args = parser.parse_args()
    try:
        deploy(args.action or 'deploy', args.release)
    except (KeyError, OSError, ValueError, subprocess.SubprocessError):
        sys.exit('Release failed: check package, verified SSH settings and remote phase. '
                 'Run --check before recovery; see deploy/pero/README.md.')
