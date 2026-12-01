#!/usr/bin/env sh
# Install statediff as a systemd service. Run as root.
set -eu

PREFIX=/usr/local
BINDIR="$PREFIX/bin"
SHAREDIR="$PREFIX/share/statediff"
CONFDIR=/etc/statediff
UNIT=/etc/systemd/system/statediff.service

SRC=$(cd "$(dirname "$0")/.." && pwd)

if [ "$(id -u)" -ne 0 ]; then
	echo "install.sh must be run as root (try: sudo $0)" >&2
	exit 1
fi

# Build the binary if it is not already present next to the sources.
if [ ! -x "$SRC/statediff" ]; then
	if command -v go >/dev/null 2>&1; then
		echo "building statediff ..."
		( cd "$SRC" && go build -o statediff . )
	else
		echo "no prebuilt ./statediff and no 'go' in PATH; build it first" >&2
		exit 1
	fi
fi

echo "installing binary  -> $BINDIR/statediff"
install -Dm0755 "$SRC/statediff" "$BINDIR/statediff"

echo "installing readme  -> $SHAREDIR/README.md"
install -Dm0644 "$SRC/README.md" "$SHAREDIR/README.md"

# Preserve an existing config; only install the default the first time.
if [ ! -f "$CONFDIR/statediff.conf" ]; then
	echo "installing config  -> $CONFDIR/statediff.conf"
	install -Dm0644 "$SRC/packaging/statediff.conf" "$CONFDIR/statediff.conf"
else
	echo "keeping existing   -> $CONFDIR/statediff.conf (not overwritten)"
fi

echo "installing unit    -> $UNIT"
install -Dm0644 "$SRC/packaging/statediff.service" "$UNIT"

echo "installing unit    -> /etc/systemd/system/statediff-dashboard.service"
install -Dm0644 "$SRC/packaging/statediff-dashboard.service" /etc/systemd/system/statediff-dashboard.service

echo "reloading systemd ..."
systemctl daemon-reload

echo
echo "Installed. Next steps:"
echo "  systemctl enable --now statediff statediff-dashboard   # start both at boot and now"
echo "  systemctl status statediff                 # monitor daemon"
echo "  journalctl -u statediff -f                 # follow status output"
echo "  tail -f /var/log/statediff/alerts.jsonl        # follow change alerts"
echo "  xdg-open http://127.0.0.1:8787             # open the dashboard"
