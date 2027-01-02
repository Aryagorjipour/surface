package connectorclient

import (
	"net"
	"net/url"
	"strings"

	"github.com/Aryagorjipour/surface/pkg/session"
)

// RemotePeer is a parsed `<pubkey>@<connector-url>` address.
type RemotePeer struct {
	// PubKey is the unpadded base64url identity public key.
	PubKey string
	// Origin is the remote connector base URL, without a trailing slash.
	Origin string
}

// Address returns the canonical `<pubkey>@<connector-url>` form.
func (p RemotePeer) Address() string {
	if p.PubKey == "" || p.Origin == "" {
		return ""
	}
	return p.PubKey + "@" + p.Origin
}

// ParseRemoteAddr parses `<pubkey>@<connector-url>`.
// pubkey is an unpadded base64url identity public key.
// connector-url is an http or https origin such as https://b.example.com
// or http://127.0.0.1:8082.
func ParseRemoteAddr(addr string) (RemotePeer, error) {
	addr = strings.TrimSpace(addr)
	pub, origin, ok := strings.Cut(addr, "@")
	if !ok || pub == "" || origin == "" {
		return RemotePeer{}, ErrInvalid
	}
	if !session.ValidPublic(pub) {
		return RemotePeer{}, ErrInvalid
	}
	normalized, err := NormalizeOrigin(origin)
	if err != nil {
		return RemotePeer{}, err
	}
	return RemotePeer{PubKey: pub, Origin: normalized}, nil
}

// IsRemoteAddr reports whether addr is a remote peer address.
func IsRemoteAddr(addr string) bool {
	_, err := ParseRemoteAddr(addr)
	return err == nil
}

// NormalizeOrigin trims a connector base URL and requires http or https.
func NormalizeOrigin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimRight(raw, "/")
	if raw == "" {
		return "", ErrInvalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", ErrInvalid
	}
	if u.Path != "" && u.Path != "/" {
		return "", ErrInvalid
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return "", ErrInvalid
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", ErrInvalid
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if port := u.Port(); port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	u.Path = ""
	u.User = nil
	return u.String(), nil
}
