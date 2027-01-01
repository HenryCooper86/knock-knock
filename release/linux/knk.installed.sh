# The service runs its own copy of knk. This gives it the one that was just
# installed, and puts the one before back if it does not work.
if [ -e /etc/systemd/system/knock.service ] && [ -d /run/systemd/system ]; then
	/usr/bin/knk service update || echo "The knock service still runs the program it had. The command knk is the new one."
fi
