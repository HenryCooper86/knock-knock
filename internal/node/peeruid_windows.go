package node

import "net"

// peerUID answers for whoever is on the other end. Windows does not say which
// user that is. Who may connect at all is decided before this, by the
// permissions of the folder the socket is in: the system, the administrators
// and the user who enrolled this device. So everyone who got this far counts
// as the administrator.
func peerUID(*net.UnixConn) (int, error) { return 0, nil }
