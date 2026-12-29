"""Fake SSH, Docker and curl commands for docker_deploy_test, no network."""
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
command = Path(sys.argv[0]).name
root = Path(os.environ['FAKE_ROOT'])
if command == 'ssh':
    assert 'StrictHostKeyChecking=yes' in args and 'IdentitiesOnly=yes' in args
    assert Path(args[args.index('-i') + 1]).stat().st_mode & 0o077 == 0
    assert 'PERO_SSH_PRIVATE_KEY' not in os.environ
    os.execv('/bin/sh', ['sh', '-c', args[-1]])

with (root / 'calls').open('a') as log:
    print(command, *args, file=log)
state_file = root / 'engine.json'
s = json.loads(state_file.read_text())
fault = os.environ.get('FAULT')
issuer = 'https://auth.example.org'
jwk = {'alg': 'RS256', 'kty': 'RSA', 'use': 'sig', 'kid': 'fixture', 'n': 'x'*342, 'e': 'AQAB'}
print('private-error-sentinel', file=sys.stderr)
if command == 'curl':
    path = args[-1].removeprefix('http://127.0.0.1:8080')
    if path == '/ready' and fault == 'timeout':
        sys.exit(28)
    bodies = {
        '/ready': {'data': {'status': 'ok', 'dependencies': {'database': True, 'redis': True}}},
        '/.well-known/openid-configuration': {
            'issuer': issuer if fault != 'discovery' else 'https://wrong.example.org',
            'authorization_endpoint': issuer + '/oauth2/authorize',
            'token_endpoint': issuer + '/api/oauth2/token',
            'jwks_uri': issuer + '/api/oauth2/jwks',
        },
        '/api/oauth2/jwks': {'keys': [] if fault == 'jwks' else [
            {**jwk, 'n': 'y'*342} if fault == 'wrong-key' else jwk]},
        '/sso/login': {'view': 'ErrorView' if fault == 'login' else 'LoginView',
                       'data': {'csrf_token': 'private-error-sentinel'}},
    }
    if 'Accept: text/html' in args:
        print('<div id="root"></div><script type="module" src="/static/assets/index.js"></script>')
    elif path.endswith('.js'):
        print('export const loaded = true;')
    else:
        print(json.dumps(bodies[path]))
    if '%{content_type}' in args[args.index('--write-out') + 1]:
        mime = 'text/plain' if fault == 'json-mime' else 'application/json'
        if 'Accept: text/html' in args:
            mime = 'text/html; charset=utf-8'
        elif path.endswith('.js'):
            mime = 'text/plain' if fault == 'script-mime' else 'text/javascript; charset=utf-8'
        print(mime)
    print(200)
    sys.exit()

assert command == 'docker'
images = s['images']
if args[:2] == ['image', 'load']:
    data = json.loads(Path(args[-1]).read_text())
    images[data['tag']] = data['id']
    s['compiled'][data['id']] = data['compiled']
    print('Loaded image: ' + data['tag'])
elif args[:2] == ['image', 'inspect']:
    image = args[-1]
    if image.startswith('sha256:'):
        assert image in images.values()
    else:
        image = images[image]
    print(image, 'linux/arm64' if fault == 'platform' else 'linux/amd64')
elif args[0] == 'tag':
    images[args[2]] = args[1]
elif args[:2] == ['image', 'rm']:
    # Docker refuses to delete the last reference to the running container image.
    if images[args[-1]] == s['running'] and list(images.values()).count(s['running']) == 1:
        sys.exit(1)
    del images[args[-1]]
elif args[:2] == ['image', 'ls']:
    print('\n'.join(k for k in images if k.startswith('pero-release:')))
elif args[0] == 'ps':
    print('pero-user-center')
elif args[0] == 'inspect':
    print(s['running'], s['status'], 'healthy')
elif args[0] == 'run':
    assert '--read-only' in args and '--release-check' in args
    if fault == 'bad-config':
        sys.exit(2)
    image = args[-2]
    if fault == 'old-jwks':
        jwk['kid'] = 'active'
    if fault == 'empty-kid':
        jwk['kid'] = ''
    print(json.dumps({'issuer': issuer, 'kid': jwk['kid'], 'jwk': jwk,
                      'compiled': s['compiled'][image], 'applied': s['db']}))
elif args[0] == 'compose':
    env = Path(args[args.index('--env-file') + 1]).read_text().strip().split('=')[1]
    name = 'pero-user-center:' + env
    if 'config' in args:
        if fault == 'compose':
            sys.exit(1)
        print(name)
    elif 'up' in args:
        assert '--no-build' in args
        s['running'] = images[name] if fault != 'mismatch' else 'sha256:' + 'f'*64
        s['status'] = 'running'
        if fault != 'startup':
            s['db'] = s['compiled'][images[name]]
        else:
            state_file.write_text(json.dumps(s))
            sys.exit(1)
    else:
        sys.exit(3)
elif args[0] == 'stop':
    if fault != 'restart':
        s['status'] = 'exited'
    if fault == 'interrupt-pair':
        # The second rename fails after the Compose replacement.
        Path('.env').unlink()
        Path('.env').mkdir()
    if fault == 'commit-at-stop':
        s['db'].append(['999_unknown.sql', 'd'*64])
else:
    sys.exit(4)
state_file.write_text(json.dumps(s))
