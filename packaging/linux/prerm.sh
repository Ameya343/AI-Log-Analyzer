#!/bin/sh
# Before removing the package (not before an upgrade: dpkg says "upgrade", rpm says 1). Data and key stay.
case "$1" in
    remove|0) [ ! -d /run/systemd/system ] || systemctl disable --now ala || true ;;
esac
