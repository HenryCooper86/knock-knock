if [ -d /run/systemd/system ]; then
	systemctl disable --now knock-server || true
fi
