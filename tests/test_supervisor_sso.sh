#!/bin/bash
# tests/test_supervisor_sso.sh -- supervisor/server.py trusted-header SSO (NPM + Authelia, npm-sso 0003).
# Starts the chat on a throwaway port with a throwaway password, TLS cert and SSO secret, then checks:
# no auth 401; forged Remote-User 401; valid secret from an untrusted peer 401 (even with a spoofed
# X-Real-IP); unlisted user 401; allowed user via trusted proxy 200; X-Supervisor-Token still 200.
set -u
ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
T="$(mktemp -d)"; PIDS=""
trap 'for p in $PIDS; do kill $p 2>/dev/null; done; rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "ok $*"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL $*"; }
check() { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1 (got $2, want $3)"; fi; }

mkdir -p "$T/home/.config/supervisor-tls" "$T/home/agents/supervisor"; cp "$ROOT/agents.json" "$T/home/agents/"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -keyout "$T/home/.config/supervisor-tls/key.pem" -out "$T/home/.config/supervisor-tls/cert.pem" >/dev/null 2>&1
python3 -c 'import base64,hashlib,secrets; s=secrets.token_bytes(16); print("pbkdf2_sha256$1000$%s$%s" % (base64.b64encode(s).decode(), base64.b64encode(hashlib.pbkdf2_hmac("sha256", b"unused-test-password", s, 1000)).decode()))' > "$T/home/.config/supervisor-auth"
SECRET="$(openssl rand -hex 32)"          # throwaway, never printed
printf '%s\n' "$SECRET" > "$T/home/.config/supervisor-sso.secret"; chmod 600 "$T/home/.config/supervisor-sso.secret"
PORT=$((20000 + RANDOM % 20000)); PORT2=$((PORT + 1))

start() {  # port trusted_proxies
  SUPERVISOR_HOME="$T/home" SUPERVISOR_DIR="$T/home/agents/supervisor" SUPERVISOR_BIND=127.0.0.1 \
  SUPERVISOR_PORT="$1" SUPERVISOR_TRUSTED_PROXIES="$2" SUPERVISOR_SSO_USERS=labadmin \
  SUPERVISOR_SSO_SECRET_FILE="$T/home/.config/supervisor-sso.secret" \
  KUMA_PUSH_SUPERVISOR_APPROVALS= timeout 120 python3 "$ROOT/supervisor/server.py" >"$T/srv-$1.log" 2>&1 &
  PIDS="$PIDS $!"
  for _ in $(seq 50); do curl -sk -o /dev/null "https://127.0.0.1:$1/" && return 0; sleep 0.1; done
  echo "FAIL server on $1 did not start"; cat "$T/srv-$1.log"; return 1
}
code() { curl -sk -o "$T/body" -w '%{http_code}' "$@"; }

# Server A: 127.0.0.1 is a trusted proxy.
start "$PORT" "127.0.0.1" || exit 1
A="https://127.0.0.1:$PORT"
check "1 no auth -> 401" "$(code -X POST -H 'Content-Type: application/json' -d '{}' "$A/api/whoami")" 401
check "1b GET /api/me no auth -> 401" "$(code "$A/api/me")" 401
check "2 forged Remote-User, no secret -> 401" "$(code -X POST -H 'Content-Type: application/json' -H 'Remote-User: labadmin' -d '{}' "$A/api/whoami")" 401
check "2b forged Remote-User, wrong secret -> 401" "$(code -H 'Remote-User: labadmin' -H "X-Supervisor-SSO-Secret: $(openssl rand -hex 32)" "$A/api/me")" 401
check "4 valid secret, unlisted user -> 401" "$(code -X POST -H 'Content-Type: application/json' -H 'Remote-User: mallory' -H "X-Supervisor-SSO-Secret: $SECRET" -d '{}' "$A/api/whoami")" 401
check "4b valid secret, no Remote-User -> 401" "$(code -H "X-Supervisor-SSO-Secret: $SECRET" "$A/api/me")" 401
check "5 valid secret, allowed user, trusted proxy -> 200" "$(code -X POST -H 'Content-Type: application/json' -H 'Remote-User: labadmin' -H "X-Supervisor-SSO-Secret: $SECRET" -d '{}' "$A/api/whoami")" 200
check "5b GET /api/me via SSO -> 200" "$(code -H 'Remote-User: labadmin' -H "X-Supervisor-SSO-Secret: $SECRET" "$A/api/me")" 200
check "5c GET /api/me reports sso" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("auth"))' "$T/body")" sso
check "5d SSO approvals list -> 200" "$(code -X POST -H 'Content-Type: application/json' -H 'Remote-User: labadmin' -H "X-Supervisor-SSO-Secret: $SECRET" -d '{}' "$A/api/approvals")" 200
TOK="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
python3 -c 'import hashlib,json,sys,time; json.dump({hashlib.sha256(sys.argv[1].encode()).hexdigest(): time.time()+3600}, open(sys.argv[2]+"/home/agents/supervisor/state/sessions.json","w"))' "$TOK" "$T" 2>/dev/null \
  || { mkdir -p "$T/home/agents/supervisor/state"; python3 -c 'import hashlib,json,sys,time; json.dump({hashlib.sha256(sys.argv[1].encode()).hexdigest(): time.time()+3600}, open(sys.argv[2]+"/home/agents/supervisor/state/sessions.json","w"))' "$TOK" "$T"; }
# sessions are loaded at start: restart server A so it picks the session up
for p in $PIDS; do kill $p 2>/dev/null; done; PIDS=""; sleep 0.5
start "$PORT" "127.0.0.1" || exit 1
check "6 X-Supervisor-Token -> 200" "$(code -X POST -H 'Content-Type: application/json' -H "X-Supervisor-Token: $TOK" -d '{}' "$A/api/whoami")" 200
check "6b GET /api/me with token reports token" "$(code -H "X-Supervisor-Token: $TOK" "$A/api/me")" 200
check "6c GET /api/me auth=token" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("auth"))' "$T/body")" token
check "6d bad X-Supervisor-Token -> 401" "$(code -X POST -H 'Content-Type: application/json' -H 'X-Supervisor-Token: nope' -d '{}' "$A/api/whoami")" 401

# Server B: 127.0.0.1 is NOT a trusted proxy.
start "$PORT2" "192.0.2.10" || exit 1
B="https://127.0.0.1:$PORT2"
check "3 valid secret + user from untrusted peer -> 401" "$(code -X POST -H 'Content-Type: application/json' -H 'Remote-User: labadmin' -H "X-Supervisor-SSO-Secret: $SECRET" -d '{}' "$B/api/whoami")" 401
check "3b untrusted peer spoofing X-Real-IP of the proxy -> 401" "$(code -H 'Remote-User: labadmin' -H "X-Supervisor-SSO-Secret: $SECRET" -H 'X-Real-IP: 192.0.2.10' -H 'X-Forwarded-For: 192.0.2.10' "$B/api/me")" 401
check "3c token still works on untrusted path -> 200" "$(code -X POST -H 'Content-Type: application/json' -H "X-Supervisor-Token: $TOK" -d '{}' "$B/api/whoami")" 200

echo "supervisor SSO: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
