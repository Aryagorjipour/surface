package relay

import (
	"net"

	"github.com/Aryagorjipour/surface/internal/netguard"
)

// peerAllowed reports whether the relay may create a permission or channel
// bind to peerIP. By default it refuses loopback, unspecified, this-network
// 0.0.0.0/8, link-local, RFC1918, IPv6 unique-local, deprecated site-local
// fec0::/10, CGNAT, multicast, reserved 240.0.0.0/4 (including broadcast),
// IETF protocol assignments 192.0.0.0/24, benchmarking 198.18.0.0/15, and
// the relay's own PublicIP and listen IPs. IPv4-mapped addresses and IPv6
// forms that embed IPv4 (NAT64 64:ff9b::/96 and 64:ff9b:1::/48, 6to4
// 2002::/16, and IPv4-compatible ::/96) are checked with the same IPv4
// rules after the embedded address is extracted. allowPrivate lifts only
// the loopback, private, link-local, CGNAT, and self refusals.
func peerAllowed(peerIP net.IP, allowPrivate bool, self ...net.IP) bool {
	if peerIP == nil {
		return false
	}
	if netguard.AlwaysDenied(peerIP) {
		return false
	}
	if allowPrivate {
		return true
	}
	if netguard.Private(peerIP) {
		return false
	}
	return !matchesSelf(peerIP, self)
}

func matchesSelf(ip net.IP, self []net.IP) bool {
	embedded := netguard.EmbeddedIPv4(ip)
	for _, candidate := range self {
		if candidate == nil {
			continue
		}
		if ip.Equal(candidate) {
			return true
		}
		if embedded != nil && candidate.Equal(embedded) {
			return true
		}
		if other := netguard.EmbeddedIPv4(candidate); other != nil && ip.Equal(other) {
			return true
		}
		if embedded != nil {
			if other := netguard.EmbeddedIPv4(candidate); other != nil && embedded.Equal(other) {
				return true
			}
		}
	}
	return false
}
