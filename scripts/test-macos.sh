#!/bin/bash
set -euo pipefail
app="$1"
resources="$app/Contents/Resources"
stage="$(mktemp -d "${TMPDIR:-/tmp}/nava-test.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
python3 - "$resources/bridge/NavaBridge" "$stage" <<'PY'
import json, pathlib, subprocess, sys
bridge, stage = sys.argv[1], pathlib.Path(sys.argv[2])
def request(payload):
    result = subprocess.run([bridge], input=json.dumps(payload), text=True, capture_output=True, timeout=30, check=True)
    return json.loads(result.stdout)
result = request({"action": "import", "text": "trojan://test-password@127.0.0.1:443?security=tls&sni=example.com#Smoke"})
assert len(result['profiles']) == 1, result
config = request({"action": "build", "server": result['profiles'][0], "proxyPort": 20808, "bridgePort": 20809, "apiPort": 20810})
sing = json.loads(config['singBox'])
assert all(i['type'] != 'tun' and i.get('listen') == '127.0.0.1' for i in sing['inbounds'])
assert config['apiSecret']
assert sing['dns']['final'] == 'dns-proxy'
assert sing['log']['level'] == 'warn'
assert not any(rule.get('action') == 'sniff' for rule in sing['route']['rules'])
(stage / 'sing.json').write_text(config['singBox'])
if config.get('xray'):
    (stage / 'xray.json').write_text(config['xray'])
bad = subprocess.run([bridge], input='{"action":"unknown"}', text=True, capture_output=True, timeout=30)
assert bad.returncode != 0
PY
"$resources/cores/sing-box" check -c "$stage/sing.json"
if [ -f "$stage/xray.json" ]; then "$resources/cores/xray" run -test -c "$stage/xray.json"; fi
plutil -lint "$app/Contents/Info.plist"
echo 'Passed: bridge import/build, loopback proxy configuration, engine validation, invalid request, app metadata.'
