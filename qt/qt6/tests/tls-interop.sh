#!/bin/bash
# Copyright (C) 2026 wolfSSL Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Interop checks of the wolfSSL backend against OpenSSL's s_server/s_client.
#
# usage: tls-interop.sh <path-to-tlscheck-binary>
#
# Needs openssl(1) on PATH and port 11111 free. Test certificates are
# generated in a temporary directory. Prints one PASS/FAIL line per check
# and exits non-zero if any check failed.

set -u
T=$(realpath "${1:?usage: $0 <tlscheck binary>}")
export LC_ALL=C.UTF-8
PORT=11111
W=$(mktemp -d)
trap 'pkill -f "s_server -accept $PORT" 2>/dev/null; rm -rf "$W"' EXIT
cd "$W"

# --- test PKI: a CA, an RSA and an ECDSA server certificate for localhost ---
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 \
    -subj "/CN=tlscheck CA" 2>/dev/null
printf "subjectAltName=DNS:localhost,IP:127.0.0.1\n" > ext
openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem \
    -days 30 -extfile ext 2>/dev/null
openssl ecparam -name prime256v1 -out ec.param
openssl req -newkey ec:ec.param -nodes -keyout ecsrv.key -out ecsrv.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in ecsrv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out ecsrv.pem \
    -days 30 -extfile ext 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other.pem -days 30 \
    -subj "/CN=www.example.com" 2>/dev/null

# encrypted copies of the server key, and a PKCS#12 bundle (AES-256, PBES2)
openssl pkey -in srv.key -aes256 -passout pass:secret -out srv-aes.key
openssl rsa -in srv.key -des3 -traditional -passout pass:secret -out srv-des3.key 2>/dev/null
openssl pkcs12 -export -in srv.pem -inkey srv.key -certfile ca.pem -passout pass:secret \
    -out srv.p12 2>/dev/null

# timeout(1) is GNU coreutils; macOS has none (Homebrew's coreutils installs
# gtimeout). Fall back to perl's alarm, which macOS ships.
if ! command -v timeout >/dev/null; then
    if command -v gtimeout >/dev/null; then
        timeout() { gtimeout "$@"; }
    else
        timeout() { perl -e 'alarm shift; exec @ARGV or die "exec: $!\n"' "$@"; }
    fi
fi

FAILED=0
check() { # check <name> <output file> <grep -E pattern> [<pattern that must not appear>]
    if grep -Eq "$3" "$2" && { [ -z "${4:-}" ] || ! grep -Eq "$4" "$2"; }; then
        echo "PASS  $1"
    else
        echo "FAIL  $1"; sed 's/^/      | /' "$2"; FAILED=1
    fi
}

start_server() { # start_server <s_server args...>
    openssl s_server -accept $PORT "$@" > s_server.log 2>&1 &
    SERVER=$!
    sleep 0.5
}
stop_server() { kill $SERVER 2>/dev/null; wait $SERVER 2>/dev/null; }

client() { # client <output> <tlscheck args...>
    local out=$1; shift
    timeout 20 "$T" --port $PORT "$@" > "$out" 2>&1
}

# --- client against s_server ---
for v in tls1_2 tls1_3; do
    q=$([ $v = tls1_2 ] && echo TLSv1.2 || echo TLSv1.3)
    start_server -cert srv.pem -key srv.key -www -$v
    client out --ca ca.pem; check "client RSA $q, send/receive" out "protocol=$q.*" ; check "  ...data received" out "read [0-9]+ bytes: HTTP/1.0 200"
    stop_server
    start_server -cert ecsrv.pem -key ecsrv.key -www -$v
    client out --ca ca.pem; check "client ECDSA $q" out "protocol=$q.*" ; check "  ...data received" out "read [0-9]+ bytes: HTTP/1.0 200"
    stop_server
done

start_server -cert srv.pem -key srv.key -www
client out --ca ca.pem; check "client, any version -> TLS 1.3" out "protocol=TLSv1.3"
client out; check "unknown CA -> sslErrors, handshake fails" out "sslError: The issuer certificate" "^encrypted"
client out --ignore-errors; check "unknown CA, ignoreSslErrors() -> encrypted" out "^encrypted"
client out --ca ca.pem --host 127.0.0.1; check "connect by IP (SAN IP:127.0.0.1)" out "^encrypted"
stop_server

start_server -cert other.pem -key other.key -www
client out --ca other.pem; check "host name mismatch" out "sslError: The host name did not match"
stop_server

start_server -cert ca.pem -key ca.key -www
client out; check "self-signed peer" out "sslError: The certificate is self-signed"
stop_server

# --- ALPN, SNI ---
start_server -cert srv.pem -key srv.key -www -alpn h2,http/1.1
client out --ca ca.pem --alpn h2,http/1.1; check "client ALPN negotiated h2" out "alpn=h2 alpnStatus=1"
stop_server
start_server -cert srv.pem -key srv.key -servername localhost -cert2 ecsrv.pem -key2 ecsrv.key -www -tls1_2
client out --ca ca.pem; check "SNI sent (server picks the ECDSA cert for localhost)" out "ECDHE-ECDSA"
client out --ca ca.pem --host 127.0.0.1; check "no SNI for an IP address" out "ECDHE-RSA"
stop_server

# --- session resumption ---
for v in tls1_2 tls1_3; do
    start_server -cert srv.pem -key srv.key -www -$v
    rm -f session.bin
    client out --ca ca.pem --session session.bin; check "resumption $v: first connection is new" out "server says: new session"
    client out --ca ca.pem --session session.bin; check "resumption $v: second connection resumed" out "server says: session reused"
    stop_server
done

# --- TLS 1.2 PSK ---
PSKARGS="-psk 1a2b3c4d -psk_identity Client_identity -nocert -tls1_2 -cipher PSK -www"
start_server $PSKARGS
client out --tls12 --psk Client_identity:1a2b3c4d --verify-none; check "PSK TLS 1.2, right key" out "cipher=[A-Z-]*PSK"
stop_server
start_server $PSKARGS
client out --tls12 --psk Client_identity:ffff --verify-none; check "PSK TLS 1.2, wrong key fails" out "socket error 13" "^encrypted"
stop_server
start_server -cert srv.pem -key srv.key -www
client out --ca ca.pem --psk Client_identity:1a2b3c4d; check "TLS 1.3 client does not ask for a PSK" out "^encrypted" "psk requested"
stop_server
start_server $PSKARGS
client out --psk Client_identity:1a2b3c4d --verify-none; check "PSK TLS 1.2 server, client with TLS 1.2 and 1.3" out "protocol=TLSv1.2.*PSK"
stop_server

# --- TLS 1.3 external PSK (QT_USE_TLS_1_3_PSK, as with the OpenSSL backend) ---
PSK13ARGS="-psk 1a2b3c4d -psk_identity Client_identity -nocert -tls1_3 -www"
start_server $PSK13ARGS
client out --tls13 --psk Client_identity:1a2b3c4d --verify-none; check "PSK TLS 1.3 without QT_USE_TLS_1_3_PSK: not offered" out "socket error" "psk requested"
stop_server
export QT_USE_TLS_1_3_PSK=1
start_server $PSK13ARGS
client out --tls13 --psk Client_identity:1a2b3c4d --verify-none; check "PSK TLS 1.3, right key" out "protocol=TLSv1.3"
check "  ...no identity hint" out "^psk requested: hint= "
grep -c "^psk requested" out > count; check "  ...asked once" count "^1$"
stop_server
start_server $PSK13ARGS
client out --tls13 --psk Client_identity:ffff --verify-none; check "PSK TLS 1.3, wrong key fails" out "socket error" "^encrypted"
stop_server
start_server $PSK13ARGS
client out --psk Client_identity:1a2b3c4d --verify-none; check "PSK TLS 1.3, client with TLS 1.2 and 1.3" out "protocol=TLSv1.3"
stop_server
start_server -cert srv.pem -key srv.key -www
client out --ca ca.pem --psk Client_identity:1a2b3c4d; check "PSK TLS 1.3 offered, server without PSK -> certificate" out "^encrypted"
stop_server
unset QT_USE_TLS_1_3_PSK

# --- elliptic curves (QSslConfiguration::setEllipticCurves) ---
# RSA certificate: in TLS 1.2 supported_groups also limits ECDSA certificates
start_server -cert srv.pem -key srv.key -www -groups secp384r1
client out --ca ca.pem --curves secp384r1; check "curves: secp384r1 only, TLS 1.3" out "^encrypted"
client out --ca ca.pem --tls12 --curves secp384r1; check "curves: secp384r1 only, TLS 1.2" out "^encrypted"
client out --ca ca.pem --curves prime256v1; check "curves: no common curve -> handshake fails" out "socket error" "^encrypted"
stop_server

# --- renegotiation is refused ---
mkfifo renego.fifo
( sleep 2; echo r; sleep 4 ) > renego.fifo &
openssl s_server -accept $PORT -cert srv.pem -key srv.key -tls1_2 < renego.fifo > s_server.log 2>&1 &
SERVER=$!; sleep 0.5
client out --ca ca.pem --tls12 --send hi
check "TLS 1.2 renegotiation request -> disconnect" out "renegotiation, which is not supported"
check "  ...RFC 5746 indication sent" s_server.log "Secure Renegotiation IS supported"
stop_server; wait

# --- server against s_client ---
# Wait until the tlscheck server in the background prints "listening".
# A fixed sleep is too short for a debug Qt on macOS.
wait_listening() { # wait_listening <pid>
    for _ in $(seq 100); do
        grep -q '^listening' server.out 2>/dev/null && return
        kill -0 "$1" 2>/dev/null || return
        sleep 0.1
    done
}
server_check() { # server_check <name> <s_client args> <pattern in s_client output> <tlscheck args...>
    local name=$1 cargs=$2 pattern=$3; shift 3
    rm -f server.out
    timeout 20 "$T" --server --port $PORT "$@" > server.out 2>&1 &
    local pid=$!; wait_listening $pid
    ( echo "hello from s_client"; sleep 1 ) | timeout 10 openssl s_client -connect 127.0.0.1:$PORT \
        -CAfile ca.pem -verify_return_error $cargs > s_client.log 2>&1
    wait $pid
    cat server.out s_client.log > out
    check "$name" out "$pattern"
}
server_check "server RSA TLS 1.2" "-tls1_2" "New, TLSv1.2" --cert srv.pem --key srv.key
server_check "server RSA TLS 1.3" "-tls1_3" "New, TLSv1.3" --cert srv.pem --key srv.key
server_check "server ECDSA TLS 1.3" "-tls1_3" "New, TLSv1.3" --cert ecsrv.pem --key ecsrv.key
server_check "server echo" "" "echo:hello from s_client" --cert srv.pem --key srv.key
server_check "server ALPN" "-alpn foo,h2" "ALPN protocol: h2" --cert srv.pem --key srv.key --alpn h2,http/1.1
server_check "server key encrypted (PKCS#8, AES-256)" "-tls1_3" "New, TLSv1.3" \
    --cert srv.pem --key srv-aes.key --key-pass secret
server_check "server key encrypted (PEM, DES-EDE3-CBC)" "-tls1_2" "New, TLSv1.2" \
    --cert srv.pem --key srv-des3.key --key-pass secret
server_check "server certificate and key from PKCS#12" "-tls1_3" "New, TLSv1.3" \
    --pkcs12 srv.p12 --key-pass secret
server_check "server PSK TLS 1.2" "-tls1_2 -psk 1a2b3c4d -psk_identity Client_identity -cipher PSK" \
    "Cipher is [A-Z-]*PSK" --cert srv.pem --key srv.key --psk Client_identity:1a2b3c4d
server_check "server PSK TLS 1.3 (no certificate)" "-tls1_3 -psk 1a2b3c4d -psk_identity Client_identity" \
    "TLSv1.3, Cipher is TLS_" --psk Client_identity:1a2b3c4d
server_check "server PSK TLS 1.3, wrong key fails" "-tls1_3 -psk ffff -psk_identity Client_identity" \
    "alert decrypt error" --psk Client_identity:1a2b3c4d
server_check "server PSK TLS 1.3, s_client without PSK -> certificate" "-tls1_3" \
    "New, TLSv1.3" --cert srv.pem --key srv.key --psk Client_identity:1a2b3c4d

# --- wolfSSL backend on both ends: large transfers, readBufferSize ---
# The tlscheck server listens on 127.0.0.1 only, and on macOS "localhost"
# resolves to ::1 first, so connect by address.
echo_check() { # echo_check <name> <pattern in the client output>
    check "$1" out "$2"
    grep -Eq "$2" out || sed 's/^/      | server: /' server.out
}
for v in tls12 tls13; do
    rm -f server.out
    timeout 30 "$T" --server --port $PORT --cert srv.pem --key srv.key > server.out 2>&1 &
    pid=$!; wait_listening $pid
    client out --ca ca.pem --host 127.0.0.1 --$v --send start --size 3000000 \
        --expect 3000005
    wait $pid
    echo_check "3 MB echo, $v" "disconnected, received 3000[0-9]{3} bytes"
    rm -f server.out
    timeout 30 "$T" --server --port $PORT --cert srv.pem --key srv.key > server.out 2>&1 &
    pid=$!; wait_listening $pid
    client out --ca ca.pem --host 127.0.0.1 --$v --send start --size 1000000 \
        --readbuf 4096 --expect 1000005
    wait $pid
    echo_check "1 MB echo with readBufferSize 4096, $v" \
        "disconnected, received 1000[0-9]{3} bytes"
done

exit $FAILED
