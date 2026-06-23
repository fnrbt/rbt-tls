#!/usr/bin/env bash
# Stage B interop: mutual TLS (client certificate authentication), both roles.
set -u
cd "$(dirname "$0")/.."
DIR=$(mktemp -d)
DLL=bin/Release/net10.0/fsssl.dll
PS=44332; PC=44333
fail=0
ok(){ echo "  [PASS] $*"; }
bad(){ echo "  [FAIL] $*"; fail=1; }

dotnet build -c Release -clp:NoSummary 2>&1 | grep -E "error|Build succeeded" | head

# server cert (for openssl s_server) and a client cert (for mutual auth)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$DIR/skey.pem" -out "$DIR/scert.pem" -days 2 -subj "/CN=openssl-server" >/dev/null 2>&1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$DIR/ckey.pem" -out "$DIR/ccert.pem" -days 2 -subj "/CN=fsssl-client" >/dev/null 2>&1

echo "== Test 1: our client (with cert)  ->  openssl s_server -Verify (requires client cert) =="
openssl s_server -tls1_3 -groups P-256 -cert "$DIR/scert.pem" -key "$DIR/skey.pem" \
  -Verify 1 -CAfile "$DIR/ccert.pem" -accept "$PS" -naccept 1 -www -quiet >"$DIR/ss.out" 2>&1 &
SS=$!
sleep 1
dotnet "$DLL" client 127.0.0.1 "$PS" "$DIR/ccert.pem" "$DIR/ckey.pem" >"$DIR/c.out" 2>"$DIR/c.err"
wait $SS 2>/dev/null
if grep -q "handshake complete" "$DIR/c.err" && grep -qi "HTTP\|s_server" "$DIR/c.out"; then
  ok "openssl required + verified our client certificate (mTLS)"
else
  bad "our client cert -> openssl s_server -Verify"
  echo "--- c.err ---"; cat "$DIR/c.err"; echo "--- ss.out ---"; tail -5 "$DIR/ss.out"
fi

echo "== Test 2: openssl s_client (with cert)  ->  our server (RequestClientCertificate) =="
dotnet "$DLL" server "$PC" require >"$DIR/s.out" 2>"$DIR/s.err" &
DS=$!
sleep 1
printf 'mutual-auth-hello\n' | openssl s_client -tls1_3 -groups P-256 \
  -cert "$DIR/ccert.pem" -key "$DIR/ckey.pem" -connect "127.0.0.1:$PC" -quiet >"$DIR/oc.out" 2>"$DIR/oc.err"
wait $DS 2>/dev/null
if grep -q "handshake complete" "$DIR/s.err" && grep -q "hello from fsssl server" "$DIR/oc.out"; then
  ok "our server requested + accepted openssl's client certificate (mTLS)"
else
  bad "openssl client cert -> our server"
  echo "--- s.err ---"; cat "$DIR/s.err"; echo "--- oc.out ---"; head -8 "$DIR/oc.out"; echo "--- oc.err ---"; head "$DIR/oc.err"
fi

rm -rf "$DIR"
echo
if [ $fail -eq 0 ]; then echo "STAGE B: OK"; else echo "STAGE B: FAILED"; fi
exit $fail
