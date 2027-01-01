if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi
if [ -d /var/lib/knock-server ]; then
	echo "The server's key and its copy of the network stay in /var/lib/knock-server."
fi
