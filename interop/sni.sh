#!/usr/bin/env bash
# Certificate selection by host name, with openssl s_client as the peer.
# Run after dotnet build -c Release. No system trust or public network needed.
set -euo pipefail
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
pid=
trap 'if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || :; fi; rm -rf "$dir"' EXIT

make_cert() {
    local host=$1; shift
    openssl req -x509 -newkey "$@" -nodes -days 1 -subj "/CN=$host" \
        -addext "subjectAltName=DNS:$host" -keyout "$dir/$host.key" -out "$dir/$host.pem" 2>/dev/null
}
make_cert ec.test ec -pkeyopt ec_paramgen_curve:P-256
make_cert rsa.test rsa:2048

timeout 60 dotnet bin/Release/net10.0/fsssl.dll probe-server-sni "$dir" 5 >"$dir/server.log" 2>&1 &
pid=$!
for _ in $(seq 100); do
    port=$(sed -n 's/^port=//p' "$dir/server.log")
    if [[ -n $port ]]; then break; fi
    sleep 0.1
done

for version in tls1_2 tls1_3; do
    for host in ec.test rsa.test; do
        echo "== $host $version =="
        timeout 15 openssl s_client "-$version" -connect "127.0.0.1:$port" -servername "$host" \
            -verify_hostname "$host" -verify_return_error -CAfile "$dir/$host.pem" -quiet \
            </dev/null 2>/dev/null | grep -Fx pong
    done
done
echo '== unknown host =='
timeout 15 openssl s_client -connect "127.0.0.1:$port" -servername other.test </dev/null >"$dir/client.log" 2>&1 || :
grep -i 'unrecognized name' "$dir/client.log"
wait "$pid"
pid=
grep '^refused: ' "$dir/server.log"
echo 'SNI: OK'
