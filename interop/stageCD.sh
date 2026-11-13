#!/usr/bin/env bash
# Stage C/D interop: PSK session resumption and 0-RTT early data vs OpenSSL.
set -u
cd "$(dirname "$0")/.."
DIR=$(mktemp -d)
DLL=bin/Release/net10.0/fsssl.dll
fail=0
ok(){ echo "  [PASS] $*"; }
bad(){ echo "  [FAIL] $*"; fail=1; }

dotnet build -c Release -clp:NoSummary 2>&1 | grep -E "error|Build succeeded" | head
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$DIR/skey.pem" -out "$DIR/scert.pem" -days 2 -subj "/CN=openssl-server" >/dev/null 2>&1

echo "== Test 1: openssl s_client resumption  ->  our server (issues + accepts tickets) =="
dotnet "$DLL" server 44340 tickets 2 >"$DIR/s.out" 2>"$DIR/s.err" &
DS=$!; sleep 1
# connection 1: save the session ticket our server issues
printf 'q\n' | openssl s_client -tls1_3 -groups P-256 -connect 127.0.0.1:44340 \
  -sess_out "$DIR/sess.pem" -quiet >"$DIR/oc1.out" 2>>"$DIR/oc.err"
sleep 0.3
# connection 2: resume using that ticket
printf 'q\n' | openssl s_client -tls1_3 -groups P-256 -connect 127.0.0.1:44340 \
  -sess_in "$DIR/sess.pem" -quiet >"$DIR/oc2.out" 2>>"$DIR/oc.err"
wait $DS 2>/dev/null
if grep -q "conn 2 handshake complete.*resumed=true" "$DIR/s.err"; then
  ok "our server accepted openssl's resumption (PSK), reused ticket on conn 2"
  grep "resumed=" "$DIR/s.err" | sed 's/^/    -- /'
else
  bad "openssl resumption -> our server"
  echo "--- s.err ---"; cat "$DIR/s.err"; echo "--- oc.err ---"; tail -5 "$DIR/oc.err"
fi

echo "== Test 2: our client resumption  ->  openssl s_server (issues tickets) =="
openssl s_server -tls1_3 -groups P-256 -cert "$DIR/scert.pem" -key "$DIR/skey.pem" \
  -accept 44341 -naccept 2 -www -quiet >"$DIR/ss.out" 2>&1 &
SS=$!; sleep 1
dotnet "$DLL" resume 127.0.0.1 44341 >"$DIR/cr.out" 2>"$DIR/cr.err"
wait $SS 2>/dev/null
if grep -q "conn 2 resumed=true" "$DIR/cr.err"; then
  ok "our client resumed against openssl using an openssl-issued ticket"
  grep -E "conn 1 complete|conn 2 resumed" "$DIR/cr.err" | sed 's/^/    -- /'
else
  bad "our client resumption -> openssl s_server"
  echo "--- cr.err ---"; cat "$DIR/cr.err"
fi

echo "== Test 3: 0-RTT early data: openssl s_client  ->  our server (-early_data) =="
dotnet "$DLL" server 44342 earlydata 2 >"$DIR/se.out" 2>"$DIR/se.err" &
DE=$!; sleep 1
printf 'q\n' | openssl s_client -tls1_3 -groups P-256 -connect 127.0.0.1:44342 \
  -sess_out "$DIR/sess2.pem" -quiet >/dev/null 2>>"$DIR/e.err"
sleep 0.3
printf 'zero-rtt-from-openssl' > "$DIR/early.txt"
openssl s_client -tls1_3 -groups P-256 -connect 127.0.0.1:44342 \
  -sess_in "$DIR/sess2.pem" -early_data "$DIR/early.txt" -quiet >"$DIR/e2.out" 2>>"$DIR/e.err"
wait $DE 2>/dev/null
if grep -q "zero-rtt-from-openssl" "$DIR/se.err"; then
  ok "our server accepted + decrypted openssl's 0-RTT early data"
  grep -i "zero-rtt" "$DIR/se.err" | head -1 | sed 's/^/    -- /'
else
  bad "openssl 0-RTT -> our server"
  echo "--- se.err ---"; cat "$DIR/se.err"; echo "--- e.err ---"; tail -8 "$DIR/e.err"
fi

echo "== Test 4: 0-RTT early data: our client  ->  openssl s_server (-early_data) =="
# Interactive mode is required: OpenSSL forbids -early_data with -www.
# Relay a response only after receiving a complete application request. This
# lets the client process NewSessionTickets without timing-based stdin writes.
mkfifo "$DIR/sd.in" "$DIR/sd.pipe"
exec 3<>"$DIR/sd.in"
timeout 30s openssl s_server -tls1_3 -groups P-256 -cert "$DIR/scert.pem" -key "$DIR/skey.pem" \
  -accept 44343 -naccept 2 -early_data -quiet <"$DIR/sd.in" >"$DIR/sd.pipe" 2>"$DIR/sd.err" &
SD=$!
(
  while IFS= read -r line; do
    printf '%s\n' "$line" >>"$DIR/sd.out"
    case "$line" in
      *"GET / HTTP/1.0"*) printf 'fsssl-interop-response\n' >&3 ;;
    esac
  done <"$DIR/sd.pipe"
) &
RELAY=$!
sleep 1
timeout 30s dotnet "$DLL" resume 127.0.0.1 44343 early >"$DIR/cd.out" 2>"$DIR/cd.err"
CLIENT_RC=$?
wait "$SD"; SERVER_RC=$?
wait "$RELAY"
exec 3>&-
if [ "$CLIENT_RC" -eq 0 ] && [ "$SERVER_RC" -eq 0 ] \
  && grep -q "conn 2 resumed=true earlyAccepted=true" "$DIR/cd.err" \
  && grep -q "fsssl-0rtt-payload" "$DIR/sd.out"; then
  ok "our client resumed with accepted 0-RTT and OpenSSL received the early payload"
else
  bad "our client 0-RTT -> openssl s_server"
  echo "--- cd.err ---"; cat "$DIR/cd.err"
  echo "--- sd.err ---"; cat "$DIR/sd.err"
  echo "--- sd.out ---"; cat "$DIR/sd.out"
fi

rm -rf "$DIR"
echo
if [ $fail -eq 0 ]; then echo "STAGE C/D: OK"; else echo "STAGE C/D: FAILED"; fi
exit $fail
