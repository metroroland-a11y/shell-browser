#!/usr/bin/env bash
# Runs inside the Linux test container (see scripts/linux-integration-test.sh).
# Exercises TunnelCore end-to-end against a real OpenSSH server over loopback.
set -uo pipefail

WORK=${WORK:-/work}
BIN="$WORK/TunnelCore/.build/debug/tunnelcore-cli"
SSHD_BIN=${SSHD_BIN:-/usr/sbin/sshd}
SSH_PORT=${SSH_PORT:-2222}
PSKIP=${PQ_TEST:-0}

PASS_COUNT=0
FAIL_COUNT=0
ok() { PASS_COUNT=$((PASS_COUNT + 1)); echo "  ok: $1"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); echo "  FAIL: $1"; }
check() { # check <description> <command...>
  local description=$1; shift
  if "$@"; then ok "$description"; else fail "$description"; fi
}

TESTDIR=$(mktemp -d /tmp/tunneltest.XXXXXX)
CLI_PID=""
ORIGIN_PID=""
KYBER_PID=""

cleanup() {
  [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null
  [ -n "$ORIGIN_PID" ] && kill "$ORIGIN_PID" 2>/dev/null
  [ -n "$KYBER_PID" ] && kill "$KYBER_PID" 2>/dev/null
  if [ -f "$TESTDIR/sshd.pid" ]; then kill "$(cat "$TESTDIR/sshd.pid")" 2>/dev/null; fi
  if [ -f "$TESTDIR/sshd-pq.pid" ]; then kill "$(cat "$TESTDIR/sshd-pq.pid")" 2>/dev/null; fi
  rm -rf "$TESTDIR"
}
trap cleanup EXIT

echo "== preparing sshd on 127.0.0.1:$SSH_PORT =="
mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N "" -f "$TESTDIR/host_ed25519"
ssh-keygen -q -t ecdsa -b 256 -N "" -f "$TESTDIR/host_ecdsa"
ssh-keygen -q -t rsa -b 2048 -N "" -f "$TESTDIR/host_rsa"
ssh-keygen -q -t ed25519 -N "" -f "$TESTDIR/client_ed25519"
ssh-keygen -q -t rsa -b 2048 -N "" -f "$TESTDIR/client_rsa_openssh"
ssh-keygen -q -t rsa -b 2048 -m PEM -N "" -f "$TESTDIR/client_rsa_pem"

id tunneluser >/dev/null 2>&1 || useradd -m -s /bin/bash tunneluser
echo 'tunneluser:testpass123' | chpasswd
mkdir -p /home/tunneluser/.ssh
chmod 700 /home/tunneluser/.ssh
cat "$TESTDIR/client_ed25519.pub" "$TESTDIR/client_rsa_openssh.pub" "$TESTDIR/client_rsa_pem.pub" > /home/tunneluser/.ssh/authorized_keys
chmod 600 /home/tunneluser/.ssh/authorized_keys
chown -R tunneluser:tunneluser /home/tunneluser/.ssh

cat > "$TESTDIR/sshd_config" <<EOF
Port $SSH_PORT
ListenAddress 127.0.0.1
HostKey $TESTDIR/host_ed25519
HostKey $TESTDIR/host_ecdsa
HostKey $TESTDIR/host_rsa
PidFile $TESTDIR/sshd.pid
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
PermitRootLogin no
AllowTcpForwarding yes
GatewayPorts no
MaxStartups 100
LogLevel VERBOSE
EOF
"$SSHD_BIN" -f "$TESTDIR/sshd_config" -E "$TESTDIR/sshd.log" || { echo "sshd failed to start"; cat "$TESTDIR/sshd.log"; exit 1; }

echo "== preparing origin servers =="
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TESTDIR/key.pem" -out "$TESTDIR/cert.pem" \
  -days 1 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
python3 "$WORK/tests/linux/origin_servers.py" "$TESTDIR/cert.pem" "$TESTDIR/key.pem" &
ORIGIN_PID=$!
for _ in $(seq 1 50); do
  if python3 -c "import socket,sys; s=socket.create_connection(('127.0.0.1',18080),0.2); s.close()" 2>/dev/null; then break; fi
  sleep 0.1
done

COMMON=(--host 127.0.0.1 --port "$SSH_PORT" --user tunneluser)

run_cli() { # run_cli <outfile> <extra args...>
  local outfile=$1; shift
  : > "$outfile"; : > "$outfile.err"
  "$BIN" "${COMMON[@]}" "$@" > "$outfile" 2> "$outfile.err" &
  CLI_PID=$!
  PROXY_PORT=""
  for _ in $(seq 1 150); do
    if grep -q '^READY ' "$outfile" 2>/dev/null; then
      PROXY_PORT=$(awk '/^READY /{split($2,a,":"); print a[length(a)]}' "$outfile")
      return 0
    fi
    if ! kill -0 "$CLI_PID" 2>/dev/null; then
      echo "  cli exited early:"; cat "$outfile"; cat "$outfile.err"
      CLI_PID=""
      return 1
    fi
    sleep 0.1
  done
  echo "  cli start timeout"; cat "$outfile.err"
  return 1
}

stop_cli() {
  if [ -n "$CLI_PID" ]; then
    kill "$CLI_PID" 2>/dev/null
    wait "$CLI_PID" 2>/dev/null
    CLI_PID=""
  fi
}

echo "== 1. host key discovery / fingerprint / mismatch =="
set +e
HK_OUT=$("$BIN" "${COMMON[@]}" --password testpass123 2>"$TESTDIR/hk.err")
HK_CODE=$?
set +e
FP=$(printf '%s\n' "$HK_OUT" | awk '/^HOSTKEY /{print $2}')
EXPECTED_FP=$(ssh-keygen -lf "$TESTDIR/host_ed25519.pub" -E sha256 | awk '{print $2}')
check "first connection exits 2 with HOSTKEY line" test "$HK_CODE" = "2"
check "fingerprint derived from SSH handshake matches ssh-keygen ($FP)" test "$FP" = "$EXPECTED_FP"

set +e
"$BIN" "${COMMON[@]}" --password testpass123 --expect-fingerprint "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" >"$TESTDIR/mismatch.out" 2>"$TESTDIR/mismatch.err"
MISMATCH_CODE=$?
set +e
check "wrong pinned host key exits 3" test "$MISMATCH_CODE" = "3"
check "wrong pinned host key reports mismatch" grep -q "HOSTKEY_MISMATCH" "$TESTDIR/mismatch.err"

set +e
"$BIN" "${COMMON[@]}" --password wrong-password --expect-fingerprint "$FP" >"$TESTDIR/badpw.out" 2>"$TESTDIR/badpw.err"
BADPW_CODE=$?
set +e
check "wrong password fails (exit $BADPW_CODE)" test "$BADPW_CODE" != "0"
check "wrong password mentions authentication" grep -q "認證失敗" "$TESTDIR/badpw.err"

echo "== 1b. SSH exec channel =="
set +e
EXEC_OUT=$("$BIN" "${COMMON[@]}" --password testpass123 --expect-fingerprint "$FP" --exec "printf 'hello-exec'; printf 'err-text' >&2" 2>"$TESTDIR/exec.err")
EXEC_CODE=$?
EXEC_FAIL_OUT=$("$BIN" "${COMMON[@]}" --password testpass123 --expect-fingerprint "$FP" --exec "echo oops >&2; exit 7" 2>"$TESTDIR/execfail.err")
EXEC_FAIL_CODE=$?
set +e
check "exec channel returns stdout (exit $EXEC_CODE)" bash -c 'grep -q "STDOUT hello-exec" <<<"$1" && [ "$2" = "0" ]' _ "$EXEC_OUT" "$EXEC_CODE"
check "exec channel returns stderr" grep -q "STDERR err-text" <<<"$EXEC_OUT"
check "exec channel returns remote exit code 7 (got $EXEC_FAIL_CODE)" bash -c 'grep -q "EXIT 7" <<<"$1" && [ "$2" = "7" ]' _ "$EXEC_FAIL_OUT" "$EXEC_FAIL_CODE"

echo "== 2. password auth + HTTP proxy (plain HTTP, HTTPS CONNECT, keep-alive) =="
if run_cli "$TESTDIR/http.out" --password testpass123 --expect-fingerprint "$FP" --verbose; then
  PX="http://127.0.0.1:$PROXY_PORT"
  BODY=$(curl -sS --max-time 15 -x "$PX" "http://localhost:18080/hello?x=1" 2>"$TESTDIR/curl.err")
  check "plain HTTP GET through SSH" grep -q "hello from origin" <<<"$BODY"
  check "Host header preserved (Host=localhost:18080)" grep -q "Host=localhost:18080" <<<"$BODY"
  check "path + query preserved (Path=/hello?x=1)" grep -q "Path=/hello?x=1" <<<"$BODY"
  check "Proxy-Connection header stripped" grep -q "Proxy-Connection=$" <<<"$BODY"

  BODY=$(curl -sS --max-time 15 -k -x "$PX" "https://localhost:18443/tls" 2>"$TESTDIR/curl.err")
  check "HTTPS via CONNECT (TLS end-to-end, self-signed accepted by curl -k)" grep -q "Path=/tls" <<<"$BODY"

  BOTH=$(curl -sS --max-time 15 -x "$PX" "http://localhost:18080/first" "http://localhost:18080/second" 2>"$TESTDIR/curl.err")
  check "HTTP keep-alive: two sequential requests work" bash -c 'grep -q "Path=/first" <<<"$1" && grep -q "Path=/second" <<<"$1"' _ "$BOTH"

  ECHO=$(curl -sS --max-time 15 -x "$PX" -d "request-body-abc" "http://localhost:18080/echo" 2>"$TESTDIR/curl.err")
  check "POST request body forwarded" test "$ECHO" = "echo:request-body-abc"

  curl -sS --max-time 60 -x "$PX" "http://localhost:18080/big" -o "$TESTDIR/big.bin" 2>"$TESTDIR/curl.err"
  EXPECTED_SHA=$(python3 - "$WORK" <<'PY'
import hashlib
out = bytearray(); c = 0
while len(out) < 5*1024*1024:
    out += hashlib.sha256(str(c).encode()).digest(); c += 1
print(hashlib.sha256(bytes(out[:5*1024*1024])).hexdigest())
PY
)
  ACTUAL_SHA=$(sha256sum "$TESTDIR/big.bin" 2>/dev/null | awk '{print $1}')
  check "5 MiB download through tunnel matches sha256 ($ACTUAL_SHA)" test "$ACTUAL_SHA" = "$EXPECTED_SHA"

  # Early server banner + echo through CONNECT
  BANNER=$(python3 - "$PROXY_PORT" <<'PY'
import socket, sys
port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port), 5)
s.sendall(b"CONNECT localhost:18081 HTTP/1.1\r\nHost: localhost:18081\r\n\r\n")
buf = b""
while b"\r\n\r\n" not in buf:
    buf += s.recv(4096)
head, rest = buf.split(b"\r\n\r\n", 1)
assert head.startswith(b"HTTP/1.1 200"), head
while b"\n" not in rest:
    rest += s.recv(4096)
banner, rest = rest.split(b"\n", 1)
assert banner == b"BANNER-HELLO", banner
s.sendall(b"ping\n")
line = rest
while b"\n" not in line:
    line += s.recv(4096)
assert line.startswith(b"ECHO:ping"), line
print("banner-ok")
s.close()
PY
)
  check "CONNECT with early server banner is not lost/overtaken" test "$BANNER" = "banner-ok"
else
  fail "CLI (http) did not start"
fi
stop_cli

echo "== 3. hostname alias (api.internal -> 127.0.0.1) + HTTPS =="
if run_cli "$TESTDIR/alias.out" --password testpass123 --expect-fingerprint "$FP" --alias api.internal=127.0.0.1; then
  PX="http://127.0.0.1:$PROXY_PORT"
  BODY=$(curl -sS --max-time 15 -x "$PX" "http://api.internal:18080/alias" 2>"$TESTDIR/curl.err")
  check "alias dials 127.0.0.1 while Host stays api.internal:18080" grep -q "Host=api.internal:18080" <<<"$BODY"
  check "alias request reaches origin" grep -q "Path=/alias" <<<"$BODY"
  BODY=$(curl -sS --max-time 15 -k -x "$PX" "https://api.internal:18443/secure" 2>"$TESTDIR/curl.err")
  check "alias + CONNECT + TLS reaches HTTPS origin" grep -q "Path=/secure" <<<"$BODY"
else
  fail "CLI (alias) did not start"
fi
stop_cli

echo "== 4. SOCKS5 mode =="
if run_cli "$TESTDIR/socks.out" --password testpass123 --expect-fingerprint "$FP" --mode socks5; then
  BODY=$(curl -sS --max-time 15 --socks5-hostname "127.0.0.1:$PROXY_PORT" "http://localhost:18080/socks" 2>"$TESTDIR/curl.err")
  check "SOCKS5 plain HTTP" grep -q "Path=/socks" <<<"$BODY"
  BODY=$(curl -sS --max-time 15 -k --socks5-hostname "127.0.0.1:$PROXY_PORT" "https://localhost:18443/socks-tls" 2>"$TESTDIR/curl.err")
  check "SOCKS5 HTTPS" grep -q "Path=/socks-tls" <<<"$BODY"
  BANNER=$(python3 - "$PROXY_PORT" <<'PY'
import socket, sys, struct
port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port), 5)
s.sendall(b"\x05\x01\x00")
assert s.recv(2) == b"\x05\x00"
host = b"localhost"
s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack(">H", 18081))
reply = b""
while len(reply) < 10:
    reply += s.recv(10 - len(reply))
assert reply[:2] == b"\x05\x00", reply
data = b""
while b"\n" not in data:
    data += s.recv(4096)
assert data.startswith(b"BANNER-HELLO"), data
s.sendall(b"pong\n")
line = data.split(b"\n", 1)[1]
while b"\n" not in line:
    line += s.recv(4096)
assert line.startswith(b"ECHO:pong"), line
print("socks-banner-ok")
s.close()
PY
)
  check "SOCKS5 early banner + echo" test "$BANNER" = "socks-banner-ok"
else
  fail "CLI (socks5) did not start"
fi
stop_cli

echo "== 5. public-key auth (Ed25519, RSA OpenSSH, RSA PEM) =="
for KEY_NAME in client_ed25519 client_rsa_openssh client_rsa_pem; do
  if run_cli "$TESTDIR/key_$KEY_NAME.out" --key-file "$TESTDIR/$KEY_NAME" --expect-fingerprint "$FP"; then
    BODY=$(curl -sS --max-time 15 -x "http://127.0.0.1:$PROXY_PORT" "http://localhost:18080/key-$KEY_NAME" 2>"$TESTDIR/curl.err")
    check "key auth with $KEY_NAME" grep -q "Path=/key-$KEY_NAME" <<<"$BODY"
  else
    fail "CLI with --key-file $KEY_NAME did not start: $(cat "$TESTDIR/key_$KEY_NAME.out.err" 2>/dev/null)"
  fi
  stop_cli
done

echo "== 6. post-quantum hybrid key exchange (mlkem768x25519-sha256) =="
if [ -n "${PQ_SSH_PORT:-}" ] && [ -n "${PQ_HOST:-}" ]; then
  echo "  connecting to OpenSSH PQ-capable server at $PQ_HOST:$PQ_SSH_PORT"
  set +e
  PQ_HK=$("$BIN" --host "$PQ_HOST" --port "$PQ_SSH_PORT" --user tunneluser --password testpass123 2>"$TESTDIR/pq.err")
  PQ_CODE=$?
  set +e
  PQ_FP=$(printf '%s\n' "$PQ_HK" | awk '/^HOSTKEY /{print $2}')
  if [ "$PQ_CODE" = "2" ] && [ -n "$PQ_FP" ]; then
    if run_cli "$TESTDIR/pq.out" --host "$PQ_HOST" --port "$PQ_SSH_PORT" --password testpass123 --expect-fingerprint "$PQ_FP" --verbose; then
      sleep 0.3
      check "PQ server negotiates mlkem768x25519-sha256 (from sshd log)" grep -q "kex: algorithm: mlkem768x25519-sha256" "${PQ_SSHD_LOG:?PQ_SSHD_LOG not set}"
      BODY=$(curl -sS --max-time 15 -x "http://127.0.0.1:$PROXY_PORT" "http://localhost:18080/pq" 2>"$TESTDIR/curl.err")
      check "browsing through PQ-negotiated tunnel works" grep -q "Path=/pq" <<<"$BODY"
    else
      fail "CLI could not start against PQ server"
    fi
    stop_cli
  else
    fail "could not discover host key on PQ server (code $PQ_CODE): $(cat "$TESTDIR/pq.err")"
  fi
else
  echo "  skipped (PQ_SSH_PORT / PQ_HOST not provided)"
fi

echo
echo "RESULT: $PASS_COUNT passed, $FAIL_COUNT failed"
[ "$FAIL_COUNT" -eq 0 ]
