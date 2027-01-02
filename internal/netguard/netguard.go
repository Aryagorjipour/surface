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
