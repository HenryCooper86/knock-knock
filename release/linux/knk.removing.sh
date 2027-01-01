# Without the command nobody could stop the service or see how it is doing.
if [ -e /etc/systemd/system/knock.service ]; then
	/usr/bin/knk service remove || true
	rm -f /opt/knock-knock/knock /opt/knock-knock/knock.before # the second is of an update that was broken off
	rmdir /opt/knock-knock 2>/dev/null || true
fi
if [ -d /var/lib/knock-knock ]; then
	echo "The keys of this device stay in /var/lib/knock-knock."
fi
