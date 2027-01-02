package relay

import "net"

// peerAllowed reports whether the relay may create a permission or channel
// bind to peerIP. By default it refuses loopback, unspecified, link-local,
// RFC1918, IPv6 unique-local, CGNAT, multicast, and broadcast addresses,
// including IPv4-mapped forms of those ranges. allowPrivate lifts the
// loopback, private, link-local, and CGNAT refusals for lab or LAN use.
func peerAllowed(peerIP net.IP, allowPrivate bool) bool {
	if peerIP == nil {
		return false
	}
	if peerIP.IsUnspecified() || peerIP.IsMulticast() || isIPv4Broadcast(peerIP) {
		return false
	}
	if allowPrivate {
		return true
	}
	if peerIP.IsLoopback() || peerIP.IsLinkLocalUnicast() || peerIP.IsPrivate() || isCGNAT(peerIP) {
		return false
	}
	return true
}

func isIPv4Broadcast(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255
}

func isCGNAT(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}
