#!/bin/sh
# After installing or upgrading the .deb or .rpm: a user of its own and a master key. Starts nothing on a new server.
set -e
getent group ala >/dev/null || groupadd --system ala
getent passwd ala >/dev/null || useradd --system --gid ala --home-dir /var/lib/ala --no-create-home --shell /usr/sbin/nologin ala
install -d -o ala -g ala -m 0750 /var/lib/ala
if [ ! -e /etc/ala/ala.env ]; then
    key="$(/opt/ala/ala keygen 2>/dev/null)"
    [ -n "$key" ] || { echo "ala: could not create the master key" >&2; exit 1; }
    (umask 077; printf 'ALA_MASTER_KEY=%s\n' "$key" > /etc/ala/ala.env)
    cat <<'EOF'

ALA is installed. Start it now and at every boot:   sudo systemctl enable --now ala
Then get the code for the first administrator:      sudo ala user setup-code
and open http://127.0.0.1:8443 on this computer. Other computers need HTTPS first: see
https://github.com/Ameya343/AI-Log-Analyzer/blob/main/docs/install.md

Back up /etc/ala/ala.env. Without the key in it, nobody can read ALA's data or sign in.

EOF
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl try-restart ala
fi
