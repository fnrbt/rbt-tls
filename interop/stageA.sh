#!/usr/bin/env bash
# Stage A interop: our 1-RTT client/server against OpenSSL, both roles.
# Pins -groups P-256 because the reference adapter implements secp256r1 ECDHE.
set -u
cd "$(dirname "$0")/.."
DIR=$(mktemp -d)
DLL=bin/Release/net10.0/fsssl.dll
PORT_S=44330   # openssl server  (our client connects)
PORT_C=44331   # our server      (openssl client connects)
fail=0
note(){ echo "  -- $*"; }
ok(){ echo "  [PASS] $*"; }
bad(){ echo "  [FAIL] $*"; fail=1; }

echo "== building =="
dotnet build -c Release -clp:NoSummary 2>&1 | grep -E "error|Build succeeded" | head

echo "== generating an EC P-256 server cert for openssl =="
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$DIR/key.pem" -out "$DIR/cert.pem" -days 2 -subj "/CN=openssl-server" >/dev/null 2>&1

echo "== Test 1: our client  ->  openssl s_server =="
openssl s_server -tls1_3 -groups P-256 -cert "$DIR/cert.pem" -key "$DIR/key.pem" \
  -accept "$PORT_S" -naccept 1 -www -quiet >"$DIR/sserver.out" 2>&1 &
SS=$!
sleep 1
dotnet "$DLL" client 127.0.0.1 "$PORT_S" >"$DIR/client.out" 2>"$DIR/client.err"
wait $SS 2>/dev/null
if grep -q "handshake complete" "$DIR/client.err" && grep -qi "s_server\|HTTP\|Ciphers" "$DIR/client.out"; then
  ok "our client completed handshake with openssl and read the status page"
  note "$(grep 'handshake complete' "$DIR/client.err")"
  note "page first line: $(head -1 "$DIR/client.out")"
else
  bad "our client <-> openssl s_server"
  echo "----- client.err -----"; cat "$DIR/client.err"
  echo "----- client.out -----"; head -5 "$DIR/client.out"
fi

echo "== Test 2: openssl s_client  ->  our server =="
dotnet "$DLL" server "$PORT_C" >"$DIR/server.out" 2>"$DIR/server.err" &
DS=$!
sleep 1
printf 'hello-from-openssl-client\n' | \
  openssl s_client -tls1_3 -groups P-256 -connect "127.0.0.1:$PORT_C" -quiet >"$DIR/oclient.out" 2>"$DIR/oclient.err"
wait $DS 2>/dev/null
if grep -q "handshake complete" "$DIR/server.err" && grep -q "hello from fsssl server" "$DIR/oclient.out"; then
  ok "openssl client completed handshake with our server and read our response"
  note "$(grep 'handshake complete' "$DIR/server.err")"
  note "openssl received: $(grep -m1 'hello from fsssl' "$DIR/oclient.out")"
else
  bad "openssl s_client <-> our server"
  echo "----- server.err -----"; cat "$DIR/server.err"
  echo "----- oclient.out -----"; head -8 "$DIR/oclient.out"
  echo "----- oclient.err -----"; head -8 "$DIR/oclient.err"
fi

echo "== Test 3: HelloRetryRequest: our client (P-384 share) -> P-256-only openssl s_server =="
openssl s_server -tls1_3 -groups P-256 -cert "$DIR/cert.pem" -key "$DIR/key.pem" \
  -accept "$PORT_S" -naccept 1 -www -quiet >"$DIR/sserver3.out" 2>&1 &
SS3=$!
sleep 1
dotnet "$DLL" clienthrr 127.0.0.1 "$PORT_S" >"$DIR/c3.out" 2>"$DIR/c3.err"
wait $SS3 2>/dev/null
if grep -q "handshake complete after retry" "$DIR/c3.err" && grep -qi "HTTP\|s_server" "$DIR/c3.out"; then
  ok "our client completed a HelloRetryRequest handshake with openssl"
  note "$(grep 'after retry' "$DIR/c3.err")"
else
  bad "our client HRR <-> openssl s_server"
  echo "--- c3.err ---"; cat "$DIR/c3.err"
fi

rm -rf "$DIR"
echo
if [ $fail -eq 0 ]; then echo "STAGE A: OK"; else echo "STAGE A: FAILED"; fi
exit $fail
