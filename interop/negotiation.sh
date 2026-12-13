#!/usr/bin/env bash
# Run after dotnet build -c Release. No system trust or public network needed.
set -euo pipefail
cd "$(dirname "$0")/.."
probe=(dotnet bin/Release/net10.0/fsssl.dll)
dir=$(mktemp -d)
pid=
cleanup() {
    local status=$?
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || :; wait "$pid" || :; fi
    if (( status )); then cat "$dir"/*.log >&2 || :; fi
    rm -rf "$dir"
}
trap cleanup EXIT

for kind in ec rsa; do
    key=(rsa:2048)
    if [[ $kind == ec ]]; then key=(ec -pkeyopt ec_paramgen_curve:P-256); fi
    openssl req -x509 -newkey "${key[@]}" -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -keyout "$dir/$kind.key" -out "$dir/$kind.pem" \
        2>"$dir/keygen.log"
done
rm "$dir/keygen.log"
preferred=$("${probe[@]}" probe-groups)

# Consume the listener's startup line, not its first handshake.
mkfifo "$dir/start"
start_server() {
    local marker=$1 line
    shift
    : >"$dir/server.log"
    timeout 20 "$@" > >(tee "$dir/server.log" >"$dir/start") 2>&1 &
    pid=$!
    exec 3<"$dir/start"
    while IFS= read -r -t 8 line <&3; do
        if [[ $line == "$marker"* ]]; then return; fi
    done
    echo 'listener did not start' >&2
    return 1
}

run_case() {
    local version=$1 suite=$2 cipher=$3 group=$4 kind=${5:-ec}
    local count=1 port
    local opts=(-groups "$group" -alpn http/1.1) extra=()
    if [[ $version == 0303 ]]; then
        opts+=(-tls1_2 -cipher "$cipher")
    else
        opts+=(-tls1_3 -ciphersuites "$cipher")
        count=2
        extra=(reconnect)
    fi
    local expected="version=$version suite=$suite alpn=http/1.1 resumed="
    echo "== $cipher ($group): fsssl client =="
    port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
    start_server ACCEPT openssl s_server "${opts[@]}" -accept "127.0.0.1:$port" -naccept "$count" -www \
        -cert "$dir/$kind.pem" -key "$dir/$kind.key"
    timeout 15 "${probe[@]}" probe-client "$port" "$dir/$kind.pem" "${extra[@]}" >"$dir/client.log" 2>&1
    wait "$pid"
    pid=
    cat <&3 >/dev/null
    exec 3<&-
    grep -Fx "${expected}false" "$dir/client.log"
    if (( count == 2 )); then grep -Fx "${expected}true" "$dir/client.log"; fi

    # The fsssl probe server has a P-256 signing credential.
    if [[ $kind != ec ]]; then return 0; fi
    echo "== $cipher ($group): fsssl server =="
    start_server port= "${probe[@]}" probe-server "$dir/ec.pem" "$dir/ec.key"
    port=$(sed -n 's/^port=//p' "$dir/server.log")
    printf 'ping\n' | timeout 15 openssl s_client "${opts[@]}" -connect "127.0.0.1:$port" \
        -servername localhost -verify_hostname localhost -verify_return_error -CAfile "$dir/ec.pem" \
        -quiet -ign_eof >"$dir/client.log" 2>"$dir/verify.log"
    wait "$pid"
    pid=
    cat <&3 >/dev/null
    exec 3<&-
    grep -Fx pong "$dir/client.log"
    grep -Fx "${expected}false" "$dir/server.log"
}

run_case 0303 c02b ECDHE-ECDSA-AES128-GCM-SHA256 P-256
run_case 0303 c02c ECDHE-ECDSA-AES256-GCM-SHA384 P-256
run_case 0303 cca9 ECDHE-ECDSA-CHACHA20-POLY1305 P-256
run_case 0303 c02f ECDHE-RSA-AES128-GCM-SHA256 "$preferred" rsa
run_case 0303 c030 ECDHE-RSA-AES256-GCM-SHA384 P-256 rsa
run_case 0303 cca8 ECDHE-RSA-CHACHA20-POLY1305 "$preferred" rsa
run_case 0304 1301 TLS_AES_128_GCM_SHA256 "$preferred"
run_case 0304 1302 TLS_AES_256_GCM_SHA384 P-256
run_case 0304 1303 TLS_CHACHA20_POLY1305_SHA256 "$preferred"
echo 'NEGOTIATION: OK'
