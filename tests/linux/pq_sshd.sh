#!/usr/bin/env bash
# Runs inside an Ubuntu 26.04 container to provide an OpenSSH 10.x server
# (which supports and prefers the mlkem768x25519-sha256 hybrid PQ key exchange).
set -euo pipefail
SHARED=${SHARED:-/shared}
mkdir -p /run/sshd "$SHARED"
DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server >/dev/null
mkdir -p /tmp/pq
ssh-keygen -q -t ed25519 -N "" -f /tmp/pq/host_ed25519
id tunneluser >/dev/null 2>&1 || useradd -m -s /bin/bash tunneluser
echo 'tunneluser:testpass123' | chpasswd
cat > /tmp/pq/sshd_config <<EOF
Port 2223
ListenAddress 127.0.0.1
HostKey /tmp/pq/host_ed25519
PidFile /tmp/pq/sshd.pid
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication no
UsePAM no
PermitRootLogin no
AllowTcpForwarding yes
LogLevel DEBUG1
EOF
echo "PQ sshd: $(/usr/sbin/sshd -V 2>&1 | head -1)" > "$SHARED/sshd-pq.version"
exec /usr/sbin/sshd -D -f /tmp/pq/sshd_config -E "$SHARED/sshd-pq.log"
