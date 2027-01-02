package netguard

import "net"

var (
	blocked4 = mustCIDRs(
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"224.0.0.0/4",
		"240.0.0.0/4",
	)
	blocked6 = mustCIDRs(
		"::/128",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
		"fec0::/10",
		"ff00::/8",
	)
	nat64WellKnown = mustCIDR("64:ff9b::/96")
	nat64Local     = mustCIDR("64:ff9b:1::/48")
	sixToFour      = mustCIDR("2002::/16")
	ipv4Compatible = mustCIDR("::/96")
)

// AlwaysDenied reports whether ip is refused even when private peers are
// allowed: unspecified, 0.0.0.0/8, multicast, reserved 240.0.0.0/4 including
// broadcast, IETF 192.0.0.0/24, benchmarking 198.18.0.0/15, and IPv6
// site-local fec0::/10. IPv6 addresses that embed an IPv4 address are judged
// by that IPv4 address.
func AlwaysDenied(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return alwaysDenied4(v4)
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return true
	}
	if v4 := embedded4(ip16); v4 != nil {
		return alwaysDenied4(v4)
	}
	return ip.IsUnspecified() || ip.IsMulticast() || siteLocal(ip16)
}

// Private reports whether ip is loopback, private, link-local, or CGNAT.
// IPv6 addresses that embed an IPv4 address are judged by that IPv4 address.
func Private(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return cgnat(v4)
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return false
	}
	if v4 := embedded4(ip16); v4 != nil {
		return private4(v4)
	}
	return false
}

// EmbeddedIPv4 returns the IPv4 address carried by an IPv4, IPv4-mapped,
// NAT64, 6to4, or IPv4-compatible address. Other addresses return nil.
func EmbeddedIPv4(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return nil
	}
	return embedded4(ip16)
}

func alwaysDenied4(ip net.IP) bool {
	if ip == nil || ip.Equal(net.IPv4bcast) {
		return true
	}
	return ip[0] == 0 ||
		ip[0] >= 240 ||
		(ip[0] == 192 && ip[1] == 0 && ip[2] == 0) ||
		(ip[0] == 198 && (ip[1] == 18 || ip[1] == 19)) ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

func private4(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() || cgnat(ip)
}

func cgnat(ip net.IP) bool {
	return ip != nil && ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127
}

func siteLocal(ip16 net.IP) bool {
	return ip16 != nil && ip16[0] == 0xfe && ip16[1]&0xc0 == 0xc0
}

// Allowed reports whether ip is a public unicast address that federation
// may dial. Loopback, private, link-local, metadata, and other special-use
// ranges are refused. IPv6 addresses that embed an IPv4 address are judged
// by that IPv4 address.
func Allowed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return allowed4(v4)
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return false
	}
	if v4 := embedded4(ip16); v4 != nil {
		return allowed4(v4)
	}
	for _, block := range blocked6 {
		if block.Contains(ip16) {
			return false
		}
	}
	return true
}

func allowed4(ip net.IP) bool {
	if ip == nil || ip.Equal(net.IPv4bcast) {
		return false
	}
	for _, block := range blocked4 {
		if block.Contains(ip) {
			return false
		}
	}
	return true
}

func embedded4(ip net.IP) net.IP {
	switch {
	case nat64WellKnown.Contains(ip):
		return net.IPv4(ip[12], ip[13], ip[14], ip[15]).To4()
	case nat64Local.Contains(ip):
		return net.IPv4(ip[6], ip[7], ip[9], ip[10]).To4()
	case sixToFour.Contains(ip):
		return net.IPv4(ip[2], ip[3], ip[4], ip[5]).To4()
	case ipv4Compatible.Contains(ip):
		return net.IPv4(ip[12], ip[13], ip[14], ip[15]).To4()
	default:
		return nil
	}
}

func mustCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		out = append(out, mustCIDR(cidr))
	}
	return out
}

func mustCIDR(cidr string) *net.IPNet {
	_, block, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return block
}
