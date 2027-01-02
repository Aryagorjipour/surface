package relay

import (
	"net"
	"testing"
)

func TestPeerAllowed(t *testing.T) {
	cases := []struct {
		ip           string
		allowPrivate bool
		self         []string
		want         bool
	}{
		{ip: "127.0.0.1", want: false},
		{ip: "127.1.2.3", want: false},
		{ip: "::1", want: false},
		{ip: "::ffff:127.0.0.1", want: false},
		{ip: "0.0.0.0", want: false},
		{ip: "0.1.2.3", want: false},
		{ip: "::", want: false},
		{ip: "::ffff:0.0.0.0", want: false},
		{ip: "::ffff:0.1.2.3", want: false},
		{ip: "169.254.1.1", want: false},
		{ip: "fe80::1", want: false},
		{ip: "::ffff:169.254.1.1", want: false},
		{ip: "10.0.0.1", want: false},
		{ip: "172.16.0.1", want: false},
		{ip: "192.168.1.1", want: false},
		{ip: "fc00::1", want: false},
		{ip: "fd12:3456:789a::1", want: false},
		{ip: "::ffff:10.0.0.1", want: false},
		{ip: "::ffff:192.168.0.1", want: false},
		{ip: "100.64.0.1", want: false},
		{ip: "100.127.255.255", want: false},
		{ip: "::ffff:100.64.0.1", want: false},
		{ip: "224.0.0.1", want: false},
		{ip: "ff02::1", want: false},
		{ip: "::ffff:224.0.0.1", want: false},
		{ip: "255.255.255.255", want: false},
		{ip: "::ffff:255.255.255.255", want: false},
		{ip: "240.0.0.1", want: false},
		{ip: "255.0.0.1", want: false},
		{ip: "::ffff:240.0.0.1", want: false},
		{ip: "192.0.0.1", want: false},
		{ip: "192.0.0.170", want: false},
		{ip: "::ffff:192.0.0.1", want: false},
		{ip: "198.18.0.1", want: false},
		{ip: "198.19.255.255", want: false},
		{ip: "::ffff:198.18.0.1", want: false},
		{ip: "fec0::1", want: false},
		{ip: "feff:ffff::1", want: false},
		{ip: "64:ff9b::127.0.0.1", want: false},
		{ip: "64:ff9b::10.0.0.1", want: false},
		{ip: "64:ff9b::8.8.8.8", want: true},
		{ip: "64:ff9b:1:7f00:0:1::", want: false},
		{ip: "64:ff9b:1:a00:0:1::", want: false},
		{ip: "64:ff9b:1:808:0:808::", want: true},
		{ip: "2002:7f00:1::1", want: false},
		{ip: "2002:c0a8:1::1", want: false},
		{ip: "2002:808:808::1", want: true},
		{ip: "::127.0.0.1", want: false},
		{ip: "::10.0.0.1", want: false},
		{ip: "::8.8.8.8", want: true},
		{ip: "8.8.8.8", want: true},
		{ip: "203.0.113.10", want: true},
		{ip: "2001:db8::1", want: true},
		{ip: "::ffff:8.8.8.8", want: true},
		{ip: "100.63.255.255", want: true},
		{ip: "100.128.0.1", want: true},
		{ip: "192.0.1.1", want: true},
		{ip: "198.17.255.255", want: true},
		{ip: "198.20.0.1", want: true},
		{ip: "203.0.113.10", self: []string{"203.0.113.10"}, want: false},
		{ip: "198.51.100.20", self: []string{"198.51.100.20"}, want: false},
		{ip: "::ffff:203.0.113.10", self: []string{"203.0.113.10"}, want: false},
		{ip: "8.8.8.8", self: []string{"203.0.113.10"}, want: true},
		{ip: "127.0.0.1", allowPrivate: true, want: true},
		{ip: "10.0.0.1", allowPrivate: true, want: true},
		{ip: "192.168.1.1", allowPrivate: true, want: true},
		{ip: "100.64.0.1", allowPrivate: true, want: true},
		{ip: "169.254.1.1", allowPrivate: true, want: true},
		{ip: "fc00::1", allowPrivate: true, want: true},
		{ip: "203.0.113.10", allowPrivate: true, self: []string{"203.0.113.10"}, want: true},
		{ip: "0.0.0.0", allowPrivate: true, want: false},
		{ip: "0.1.2.3", allowPrivate: true, want: false},
		{ip: "224.0.0.1", allowPrivate: true, want: false},
		{ip: "255.255.255.255", allowPrivate: true, want: false},
		{ip: "240.0.0.1", allowPrivate: true, want: false},
		{ip: "192.0.0.1", allowPrivate: true, want: false},
		{ip: "198.18.0.1", allowPrivate: true, want: false},
		{ip: "fec0::1", allowPrivate: true, want: false},
		{ip: "64:ff9b::8.8.8.8", allowPrivate: true, want: true},
		{ip: "8.8.8.8", allowPrivate: true, want: true},
	}
	for _, tc := range cases {
		ip := net.ParseIP(tc.ip)
		if ip == nil {
			t.Fatalf("parse %s", tc.ip)
		}
		var self []net.IP
		for _, raw := range tc.self {
			parsed := net.ParseIP(raw)
			if parsed == nil {
				t.Fatalf("parse self %s", raw)
			}
			self = append(self, parsed)
		}
		got := peerAllowed(ip, tc.allowPrivate, self...)
		if got != tc.want {
			t.Errorf("peerAllowed(%s, allowPrivate=%v, self=%v) = %v, want %v", tc.ip, tc.allowPrivate, tc.self, got, tc.want)
		}
	}
	if peerAllowed(nil, false) || peerAllowed(nil, true) {
		t.Fatal("nil peer IP allowed")
	}
}
