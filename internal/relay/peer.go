package relay

import "net"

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
	embedded := embeddedIPv4(peerIP)
	if alwaysDenied(peerIP) || (embedded != nil && alwaysDenied(embedded)) {
		return false
	}
	if allowPrivate {
		return true
	}
	if restrictedPeer(peerIP) || (embedded != nil && restrictedPeer(embedded)) {
		return false
	}
	return !matchesSelf(peerIP, self) && (embedded == nil || !matchesSelf(embedded, self))
}

func alwaysDenied(ip net.IP) bool {
	if ip.IsUnspecified() || ip.IsMulticast() || isSiteLocal(ip) {
		return true
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 0 ||
		v4[0] >= 240 ||
		(v4[0] == 192 && v4[1] == 0 && v4[2] == 0) ||
		(v4[0] == 198 && (v4[1] == 18 || v4[1] == 19))
}

func restrictedPeer(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() || isCGNAT(ip)
}

func isCGNAT(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

func isSiteLocal(ip net.IP) bool {
	ip16 := ip.To16()
	return ip16 != nil && ip.To4() == nil && ip16[0] == 0xfe && ip16[1]&0xc0 == 0xc0
}

func matchesSelf(ip net.IP, self []net.IP) bool {
	for _, candidate := range self {
		if candidate != nil && ip.Equal(candidate) {
			return true
		}
		if embedded := embeddedIPv4(candidate); embedded != nil && ip.Equal(embedded) {
			return true
		}
	}
	return false
}

// embeddedIPv4 returns the IPv4 address carried by an IPv4, IPv4-mapped,
// NAT64, 6to4, or IPv4-compatible address. Other IPv6 addresses return nil.
func embeddedIPv4(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return nil
	}
	switch {
	case isNAT64WellKnown(ip16):
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]).To4()
	case isNAT64LocalUse(ip16):
		return net.IPv4(ip16[6], ip16[7], ip16[9], ip16[10]).To4()
	case ip16[0] == 0x20 && ip16[1] == 0x02:
		return net.IPv4(ip16[2], ip16[3], ip16[4], ip16[5]).To4()
	case isIPv4Compatible(ip16):
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]).To4()
	default:
		return nil
	}
}

func isNAT64WellKnown(ip16 net.IP) bool {
	return ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b &&
		ip16[4] == 0 && ip16[5] == 0 && ip16[6] == 0 && ip16[7] == 0 &&
		ip16[8] == 0 && ip16[9] == 0 && ip16[10] == 0 && ip16[11] == 0
}

func isNAT64LocalUse(ip16 net.IP) bool {
	return ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b &&
		ip16[4] == 0x00 && ip16[5] == 0x01
}

func isIPv4Compatible(ip16 net.IP) bool {
	for i := 0; i < 12; i++ {
		if ip16[i] != 0 {
			return false
		}
	}
	return true
}
