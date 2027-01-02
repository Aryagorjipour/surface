package netguard

import (
	"net"
	"testing"
)

func TestAllowed(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"203.0.113.9", true},
		{"127.0.0.1", false},
		{"127.1.2.3", false},
		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"169.254.169.254", false},
		{"169.254.0.1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"172.31.255.255", false},
		{"192.168.1.1", false},
		{"100.64.0.1", false},
		{"100.127.255.255", false},
		{"192.0.0.1", false},
		{"198.18.0.1", false},
		{"198.19.255.255", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},
		{"224.0.0.1", false},
		{"::1", false},
		{"::", false},
		{"fe80::1", false},
		{"fc00::1", false},
		{"fd12:3456:789a::1", false},
		{"fec0::1", false},
		{"ff02::1", false},
		{"2001:4860:4860::8888", true},
		{"::ffff:127.0.0.1", false},
		{"::ffff:8.8.8.8", true},
		{"::ffff:169.254.169.254", false},
		{"64:ff9b::7f00:1", false},
		{"64:ff9b::808:808", true},
		{"64:ff9b:1:7f00:0:100:0:0", false},
		{"2002:7f00:1::", false},
		{"2002:0808:0808::", true},
		{"::7f00:1", false},
		{"::808:808", true},
	}
	for _, tc := range cases {
		ip := net.ParseIP(tc.ip)
		if ip == nil {
			t.Fatalf("parse %s", tc.ip)
		}
		if got := Allowed(ip); got != tc.want {
			t.Errorf("Allowed(%s)=%v want %v", tc.ip, got, tc.want)
		}
	}
	if Allowed(nil) {
		t.Fatal("nil ip allowed")
	}
}
