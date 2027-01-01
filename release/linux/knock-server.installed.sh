if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
	systemctl try-restart knock-server || echo "knock-server does not run; see 'sudo journalctl -u knock-server'."
fi
if grep -q '^ADVERTISE=$' /etc/knock-server.conf; then
	echo "To start the server, write its address into /etc/knock-server.conf, then run:"
	echo "  sudo systemctl enable --now knock-server"
	echo "  sudo journalctl -u knock-server --no-pager -o cat    # shows the private link that makes you its owner"
fi
