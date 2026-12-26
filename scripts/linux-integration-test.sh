#!/usr/bin/env bash
# End-to-end test of TunnelCore on Linux (no Mac required).
#
#   ./scripts/linux-integration-test.sh
#
# It builds the Swift package in a swift:6.2 container, starts a local OpenSSH
# server (Ubuntu 24.04, OpenSSH 9.x) plus an OpenSSH 10.2 server in another
# container for the post-quantum key exchange check, runs origin HTTP/HTTPS/TCP
# servers, and drives tunnelcore-cli through curl / raw sockets.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)

if ! docker image inspect tunnelcore-test >/dev/null 2>&1; then
  echo "== building tunnelcore-test image =="
  docker build -t tunnelcore-test -f - "$ROOT" <<'EOF'
FROM swift:6.2-noble
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server curl python3 openssl ca-certificates && rm -rf /var/lib/apt/lists/*
EOF
fi

echo "== swift build (Linux) =="
docker run --rm -v "$ROOT":/work -w /work/TunnelCore tunnelcore-test swift build 2>&1 | tail -3

echo "== starting OpenSSH 10.2 (PQ) container on 127.0.0.1:2223 =="
PQDIR=$(mktemp -d /tmp/tunnel-pq.XXXXXX)
chmod 755 "$PQDIR"
PQ_CONTAINER=$(docker run -d --network host -v "$ROOT":/work:ro -v "$PQDIR":/shared \
  -e SHARED=/shared ubuntu:26.04 bash /work/tests/linux/pq_sshd.sh)
cleanup() {
  docker rm -f "$PQ_CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$PQDIR"
}
trap cleanup EXIT
for _ in $(seq 1 180); do
  if python3 -c "import socket; s=socket.create_connection(('127.0.0.1',2223),0.2); s.close()" 2>/dev/null; then break; fi
  sleep 0.5
done
if ! python3 -c "import socket; s=socket.create_connection(('127.0.0.1',2223),0.2); s.close()" 2>/dev/null; then
  echo "PQ sshd container failed to start:"; docker logs "$PQ_CONTAINER" | tail -20; exit 1
fi
cat "$PQDIR/sshd-pq.version" 2>/dev/null || true

echo "== running integration tests =="
docker run --rm --network host \
  -v "$ROOT":/work -v "$PQDIR":/shared \
  -e PQ_HOST=127.0.0.1 -e PQ_SSH_PORT=2223 -e PQ_SSHD_LOG=/shared/sshd-pq.log \
  -w /work tunnelcore-test bash /work/tests/linux/run.sh
