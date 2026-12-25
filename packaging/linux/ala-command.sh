#!/bin/sh
# /usr/bin/ala. Run by root, it works on the installed server: with its settings and key, as its own user.
# Run by anybody else it is the plain program.
if [ "$(id -u)" = 0 ] && [ -r /etc/ala/ala.env ]; then
    set -a
    . /etc/ala/ala.env
    ALA_CONFIG="${ALA_CONFIG:-/etc/ala/ala.yaml}"
    ALA__DATA_DIR="${ALA__DATA_DIR:-/var/lib/ala}"
    set +a
    exec runuser -u ala -- /opt/ala/ala "$@"
fi
exec /opt/ala/ala "$@"
