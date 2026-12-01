#!/usr/bin/env sh
# Remove the statediff systemd service. Run as root. Leaves data in
# /var/lib/statediff and /var/log/statediff untouched.
set -eu
if [ "$(id -u)" -ne 0 ]; then
	echo "uninstall.sh must be run as root" >&2
	exit 1
fi
systemctl disable --now statediff-dashboard 2>/dev/null || true
systemctl disable --now statediff 2>/dev/null || true
rm -f /etc/systemd/system/statediff.service /etc/systemd/system/statediff-dashboard.service
systemctl daemon-reload
echo "removed unit and stopped service."
echo "kept: /usr/local/bin/statediff, /etc/statediff, /var/lib/statediff, /var/log/statediff"
echo "remove those manually if you want them gone."
