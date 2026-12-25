package shared

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
)

type CertPair struct {
	Cert string
	Key  string
}

func ResolveCertPair(cert, key string) (CertPair, error) {
	cert = strings.TrimSpace(cert)
	key = strings.TrimSpace(key)
	if cert == "" && key == "" {
		return CertPair{}, nil
	}
	if cert == "" || key == "" {
		return CertPair{}, errors.New("certificate and key must both be set")
	}
	return CertPair{Cert: cert, Key: key}, nil
}

func (p CertPair) Serve(srv *http.Server) error {
	if p.Cert == "" {
		return srv.ListenAndServe()
	}
	return srv.ListenAndServeTLS(p.Cert, p.Key)
}

// ListenLoopback reports whether addr binds only a loopback host.
// An empty host, 0.0.0.0, ::, and any other name or address are not loopback.
func ListenLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// RequireListenTLS refuses a non-loopback cleartext listener unless insecure is set.
func RequireListenTLS(addr string, pair CertPair, insecure bool) error {
	if pair.Cert != "" || insecure || ListenLoopback(addr) {
		return nil
	}
	return fmt.Errorf("listen %s requires TLS or --insecure", addr)
}

// ParseBoolSetting reads 1/true/t as true and empty/0/false/f as false.
func ParseBoolSetting(name, raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "0", "false", "f":
		return false, nil
	case "1", "true", "t":
		return true, nil
	default:
		return false, fmt.Errorf("%s is not a boolean", name)
	}
}
