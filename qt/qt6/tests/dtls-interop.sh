#!/bin/bash
# Copyright (C) 2026 wolfSSL Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
#
# DTLS interop checks of the wolfSSL backend against OpenSSL's
# s_server/s_client, plus a few checks between two dtlscheck processes.
#
# usage: dtls-interop.sh <path-to-dtlscheck-binary>
#
# Needs openssl(1) on PATH and UDP port 11112 free. Test certificates are
# generated in a temporary directory. Prints one PASS/FAIL line per check
# and exits non-zero if any check failed.

set -u
T=$(realpath "${1:?usage: $0 <dtlscheck binary>}")
export LC_ALL=C.UTF-8
PORT=11112
W=$(mktemp -d)
SERVER= S=
# only our own children: other processes may use the same port number
trap 'kill $SERVER $S 2>/dev/null; rm -rf "$W"' EXIT
cd "$W"

# --- test PKI: a CA, RSA and ECDSA server certificates, a client cert ---
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 \
    -subj "/CN=dtlscheck CA" 2>/dev/null
printf "subjectAltName=DNS:localhost,IP:127.0.0.1\n" > ext
openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr \
    -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out srv.pem -days 30 -extfile ext 2>/dev/null
openssl ecparam -name prime256v1 -out ec.param
openssl req -newkey ec:ec.param -nodes -keyout ecsrv.key -out ecsrv.csr \
    -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in ecsrv.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out ecsrv.pem -days 30 -extfile ext 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout cli.key -out cli.csr \
    -subj "/CN=dtlscheck client" 2>/dev/null
# a v3 certificate: wolfSSL refuses v1 client certificates (RFC 8446 4.4.2)
printf "extendedKeyUsage=clientAuth\n" > cliext
openssl x509 -req -in cli.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out cli.pem -days 30 -extfile cliext 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other.pem \
    -days 30 -subj "/CN=www.example.com" 2>/dev/null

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
check() { # check <name> <output file> <grep -E pattern> [<must not appear>]
    if grep -Eq "$3" "$2" && { [ -z "${4:-}" ] || ! grep -Eq "$4" "$2"; }; then
        echo "PASS  $1"
    else
        echo "FAIL  $1"; sed 's/^/      | /' "$2"; FAILED=1
    fi
}

# openssl s_server reads what it sends from stdin and stops when stdin
# closes: feed it a reply after the handshake, then keep it open a while.
start_server() { # start_server <s_server args...>
    { sleep 2; echo "reply-from-openssl"; sleep 4; } |
        openssl s_server -accept $PORT -dtls1_2 "$@" > s_server.log 2>&1 &
    SERVER=$!
    sleep 0.5
}
stop_server() {
    kill $SERVER 2>/dev/null
    wait $SERVER 2>/dev/null
    SERVER=
}

# dtls_server <dtlscheck args...>: start a dtlscheck server in the background
# and wait until it prints "listening" (its socket is bound). Start-up can
# take more than a second (the first run of a new binary on macOS), and
# s_client sends its ClientHello only once, so a fixed sleep is not enough.
dtls_server() {
    local i
    rm -f server.log
    "$T" --server --port $PORT "$@" > server.log 2>&1 &
    S=$!
    for i in $(seq 100); do
        grep -q listening server.log 2>/dev/null && return
        sleep 0.1
    done
}

client() { # client <output> <dtlscheck args...>
    local out=$1; shift
    timeout 25 "$T" --port $PORT "$@" > "$out" 2>&1
}

# --- dtlscheck client against s_server ---
for listen in "" "-listen"; do
    tag=${listen:+ (s_server $listen)}
    start_server -cert srv.pem -key srv.key $listen
    client out --ca ca.pem
    check "client RSA DTLSv1.2$tag" out "protocol=DTLSv1.2 cipher=ECDHE-RSA"
    check "  ...data received" out "read [0-9]+ bytes: reply-from-openssl"
    stop_server
    check "  ...data sent" s_server.log "^hello"
done

start_server -cert ecsrv.pem -key ecsrv.key
client out --ca ca.pem
check "client ECDSA DTLSv1.2" out "protocol=DTLSv1.2 cipher=ECDHE-ECDSA"
check "  ...data received" out "read [0-9]+ bytes: reply-from-openssl"
stop_server

# verification errors
start_server -cert srv.pem -key srv.key
client out
check "client: unknown CA is reported and aborts" out \
    "sslError: The issuer certificate of a locally looked up certificate" \
    "^encrypted"
stop_server
start_server -cert other.pem -key other.key
client out --ca ca.pem
check "client: host name mismatch is reported" out \
    "sslError: The host name did not match"
stop_server
start_server -cert other.pem -key other.key
client out --ignore-errors
check "client: ignored errors, handshake resumes" out \
    "read [0-9]+ bytes: reply-from-openssl"
stop_server

# PSK
start_server -nocert -psk 1a2b3c4d5e6f -psk_hint QtHint
# no certificate: with the default verify mode QDtls reports
# NoPeerCertificate (as with OpenSSL), so the client does not verify
client out --psk Client_identity:1a2b3c4d5e6f --verify-none
check "client PSK DTLSv1.2" out "protocol=DTLSv1.2 cipher=.*PSK"
check "  ...identity hint" out "psk requested: hint=QtHint"
check "  ...data received" out "read [0-9]+ bytes: reply-from-openssl"
stop_server

# client certificate
start_server -cert srv.pem -key srv.key -Verify 1 -CAfile ca.pem
client out --ca ca.pem --cert cli.pem --key cli.key
check "client certificate accepted by s_server" out \
    "read [0-9]+ bytes: reply-from-openssl"
stop_server
check "  ...s_server saw it" s_server.log "subject=.*dtlscheck client"

# MTU: a small hint fragments the handshake; a peer with a large MTU sends
# datagrams bigger than our guess; application data larger than the guess
start_server -cert srv.pem -key srv.key -mtu 1500
client out --ca ca.pem --mtu 300 --size 1200
check "client --mtu 300 against s_server -mtu 1500" out \
    "protocol=DTLSv1.2"
check "  ...1205-byte datagram sent after the handshake" out "sent 1205 bytes"
check "  ...data received" out "read [0-9]+ bytes: reply-from-openssl"
stop_server
start_server -cert srv.pem -key srv.key -mtu 400
client out --ca ca.pem --connected
check "client (connected socket) against s_server -mtu 400" out \
    "read [0-9]+ bytes: reply-from-openssl"
stop_server

# --- dtlscheck server against s_client ---
for cookie in "" "--cookie"; do
    tag=${cookie:+ with cookie verification}
    dtls_server --cert srv.pem --key srv.key $cookie
    { sleep 1; echo "hello-from-openssl"; sleep 2; } |
        timeout 10 openssl s_client -dtls1_2 -connect 127.0.0.1:$PORT \
            -CAfile ca.pem -verify_return_error > s_client.log 2>&1
    wait $S; S=
    check "server DTLSv1.2$tag" server.log "protocol=DTLSv1.2"
    check "  ...data received" server.log "server read [0-9]+ bytes: hello-from-openssl"
    check "  ...echo received by s_client" s_client.log "echo:hello-from-openssl"
    check "  ...s_client verified the server" s_client.log \
        "Verify return code: 0 \(ok\)"
    check "  ...close_notify seen" server.log "peer closed the connection"
    [ -n "$cookie" ] && check "  ...HelloVerifyRequest sent" server.log \
        "client not verified yet"
done

dtls_server --cert srv.pem --key srv.key --ca ca.pem
{ sleep 1; echo "hello-from-openssl"; sleep 2; } |
    timeout 10 openssl s_client -dtls1_2 -connect 127.0.0.1:$PORT \
        -CAfile ca.pem -cert cli.pem -key cli.key > s_client.log 2>&1
wait $S; S=
check "server: client certificate verified" server.log \
    "peer: dtlscheck client chain=[12]"
check "  ...data received" server.log "server read [0-9]+ bytes: hello-from-openssl"

dtls_server --psk Client_identity:1a2b3c4d5e6f
{ sleep 1; echo "hello-from-openssl"; sleep 2; } |
    timeout 10 openssl s_client -dtls1_2 -connect 127.0.0.1:$PORT \
        -psk 1a2b3c4d5e6f -psk_identity Client_identity > s_client.log 2>&1
wait $S; S=
check "server PSK DTLSv1.2" server.log "protocol=DTLSv1.2 cipher=.*PSK"
check "  ...data received" server.log "server read [0-9]+ bytes: hello-from-openssl"

# a fragmented ClientHello: s_client with a 256-byte link MTU, as it is by
# default on macOS (no path MTU query there). wolfSSL drops ClientHello
# fragments; the plugin reassembles them.
for args in "--cert srv.pem --key srv.key" \
        "--cert srv.pem --key srv.key --cookie" \
        "--psk Client_identity:1a2b3c4d5e6f"; do
    case $args in
    --psk*) tag="PSK"; extra="-psk 1a2b3c4d5e6f -psk_identity Client_identity";;
    *--cookie) tag="cookie"; extra="-CAfile ca.pem";;
    *) tag="certificate"; extra="-CAfile ca.pem";;
    esac
    dtls_server $args
    { sleep 1; echo "hello-from-openssl"; sleep 2; } |
        timeout 10 openssl s_client -dtls1_2 -connect 127.0.0.1:$PORT \
            -mtu 256 $extra > s_client.log 2>&1
    wait $S; S=
    check "server ($tag), fragmented ClientHello" server.log \
        "server read [0-9]+ bytes: hello-from-openssl"
done

# a ClientHello larger than the server's first MTU guess (576 bytes on an
# unconnected socket), in one datagram: a long ALPN list makes it about
# 2000 bytes. The server must raise its MTU for it, also in the verifier.
ALPN=$(i=0; while [ $i -lt 120 ]; do printf 'protocol-%02d,' $i; i=$((i+1)); done)
for args in "--cert srv.pem --key srv.key" \
        "--cert srv.pem --key srv.key --cookie"; do
    case $args in
    *--cookie) tag="cookie";;
    *) tag="certificate";;
    esac
    dtls_server $args
    { sleep 1; echo "hello-from-openssl"; sleep 2; } |
        timeout 10 openssl s_client -dtls1_2 -connect 127.0.0.1:$PORT \
            -mtu 4000 -alpn "${ALPN%,}" -CAfile ca.pem > s_client.log 2>&1
    wait $S; S=
    check "server ($tag), 2000-byte ClientHello" server.log \
        "server read [0-9]+ bytes: hello-from-openssl"
done

# --- dtlscheck against dtlscheck ---
dtls_server --cert srv.pem --key srv.key --cookie --drop 1
client out --ca ca.pem
wait $S; S=
check "retransmission: first ClientHello dropped" server.log \
    "dropped a datagram"
check "  ...client retransmitted" out "handshake timeout, retransmitting"
check "  ...echo received" out "read [0-9]+ bytes: echo:hello"

dtls_server --cert srv.pem --key srv.key --mtu 300
client out --ca ca.pem --mtu 300
wait $S; S=
check "both sides --mtu 300" out "read [0-9]+ bytes: echo:hello"

exit $FAILED
