# The service runs its own copy of knk. This gives it the one that was just
# installed, and puts the one before back if it does not work. That starts the
# service, so one that somebody stopped is left alone.
if [ -e /etc/systemd/system/knock.service ] && [ -d /run/systemd/system ]; then
	case $(systemctl show -p ActiveState --value knock) in
	inactive | failed) echo "The knock service is stopped and stays so. To start it with this knk: sudo knk service update" ;;
	*) /usr/bin/knk service update || echo "The knock service still runs the program it had. The command knk is the new one." ;;
	esac
fi
