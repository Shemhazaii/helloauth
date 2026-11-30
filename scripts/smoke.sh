#!/usr/bin/env bash
# Live-stack smoke test: cheap end-to-end contract checks against a running
# local stack (:9000 backend, :3000 login web, :3001 account center).
# Not a substitute for the test suite — it catches "the deployed thing is
# misconfigured" (env vars, CORS origins, Flyway drift, dead FE envs).
set -u

BACKEND=${BACKEND_URL:-http://localhost:9000}
WEB=${WEB_URL:-http://localhost:3000}
CENTER=${CENTER_URL:-http://localhost:3001}

fail=0
ok()   { printf '  ok    %s\n' "$1"; }
bad()  { printf '  FAIL  %s (%s)\n' "$1" "$2"; fail=1; }

check_status() { # label url expected [curl-args...]
    local label=$1 url=$2 expected=$3; shift 3
    local actual
    actual=$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$@" "$url")
    if [[ "$actual" == "$expected" ]]; then ok "$label [$actual]"; else bad "$label" "got $actual, want $expected ($url)"; fi
}

check_contains() { # label url needle
    local label=$1 url=$2 needle=$3
    if curl -s -m 10 "$url" | grep -q "$needle"; then ok "$label"; else bad "$label" "'$needle' not in $url"; fi
}

echo "== backend ($BACKEND)"
check_status "health"            "$BACKEND/actuator/health" 200
check_contains "health UP"       "$BACKEND/actuator/health" '"status":"UP"'
check_status "api-docs"          "$BACKEND/api-docs" 200
check_status "swagger-ui"        "$BACKEND/swagger-ui/index.html" 200
check_contains "oidc discovery"  "$BACKEND/.well-known/openid-configuration" '"authorization_endpoint"'
check_contains "public settings" "$BACKEND/api/v1/public/settings" 'loginIdentifierPolicy'
check_status "admin api gated"   "$BACKEND/api/v1/admin/settings" 401
check_status "outbox api gated"  "$BACKEND/api/v1/admin/outbox" 401
# /login on the backend is a deliberate redirect to the FE login page
# (helloauth.web-login-url) — smoke asserts the wiring, not a 200 form.
loc=$(curl -s -m 10 -o /dev/null -D - "$BACKEND/login" | grep -i '^location:' | tr -d '\r')
[[ "$loc" == *"/login"* ]] && ok "login redirect wired" || bad "login redirect" "no Location ($loc)"

echo "== CORS (configured origins only)"
cors=$(curl -s -m 10 -o /dev/null -D - -X OPTIONS "$BACKEND/api/v1/public/settings" \
    -H 'Origin: http://localhost:3001' \
    -H 'Access-Control-Request-Method: GET' | grep -i 'access-control-allow-origin')
[[ "$cors" == *"localhost:3001"* ]] && ok "localhost:3001 allowed" || bad "CORS allowlist" "no ACAO for localhost:3001 ($cors)"
cors_bad=$(curl -s -m 10 -o /dev/null -D - -X OPTIONS "$BACKEND/api/v1/public/settings" \
    -H 'Origin: http://evil.example' \
    -H 'Access-Control-Request-Method: GET' | grep -i 'access-control-allow-origin')
[[ -z "$cors_bad" ]] && ok "unknown origin rejected" || bad "CORS deny" "evil.example got: $cors_bad"

echo "== helloauth-web ($WEB)"
check_status "login route"  "$WEB/login" 200
check_contains "login form" "$WEB/login" 'Sign in'

echo "== account center ($CENTER)"
check_status "home route"   "$CENTER/" 200

echo
if [[ $fail -eq 0 ]]; then echo "SMOKE PASSED"; else echo "SMOKE FAILED"; fi
exit $fail
