#!/usr/bin/env bash
# Attacks the running Docker stack from the outside and checks what the README and SECURITY_JOURNEY.md promise.
# Start the stack first: docker compose up --build --detach --wait
set -uo pipefail
BASE="https://localhost"
failed=0

check() { # name, expected, actual
  if [[ "$3" == "$2" ]]; then echo "ok    $1"; else echo "FAIL  $1: expected '$2', got '$3'"; failed=1; fi
}
code() { curl -sk --path-as-is -m 20 -o /dev/null -w '%{http_code}' "$@"; }

check "notes without a login are refused" 401 "$(code $BASE/api/notes)"
check "plain HTTP is redirected" 301 "$(code http://localhost/)"
check "/actuator is hidden" 404 "$(code $BASE/actuator/health)"
check "/actuator is hidden when encoded" 404 "$(code "$BASE/%61ctuator/env")"
check "a body over 1 MB is refused" 413 "$(head -c 1200000 /dev/zero | code --data-binary @- $BASE/api/notes)"
check "the app has no open port of its own" 000 "$(code http://localhost:8080/)"

headers="$(curl -sk -D- -o /dev/null $BASE/ | tr -d '\r')"
check "HSTS is sent once" 1 "$(grep -ci '^strict-transport-security: max-age=63072000' <<<"$headers")"
check "X-Frame-Options is sent once" 1 "$(grep -ci '^x-frame-options: DENY' <<<"$headers")"
check "no version in the Server header" "server: nginx" "$(grep -i '^server:' <<<"$headers")"

OPENSSL="${OPENSSL:-openssl}" # for example: OPENSSL="docker run --rm -i --network host alpine/openssl"
if $OPENSSL list -kem-algorithms 2>/dev/null | grep -q X25519MLKEM768; then
  check "hybrid post-quantum key exchange" "X25519MLKEM768" \
    "$($OPENSSL s_client -connect localhost:443 </dev/null 2>/dev/null | sed -n 's/^Negotiated TLS1.3 group: //p')"
else
  echo "skip  hybrid post-quantum key exchange: needs OpenSSL 3.5 or newer here"
fi

# A made-up X-Forwarded-For must not give each guess a fresh limit
limited="$(for i in $(seq 1 20); do
  code -H "X-Forwarded-For: 203.0.113.$i" -H 'Content-Type: application/json' \
    -d "{\"username\":\"nobody-$i\",\"password\":\"x\"}" $BASE/api/auth/token & echo
done; wait)"
check "fake IP headers do not dodge the login limit" yes "$(grep -q 429 <<<"$limited" && echo yes || echo no)"

exit $failed
