package conv

import "sync"

// offerCache remembers the first UDP offer and resends that reply.
// A different offer is refused.
type offerCache struct {
	mu    sync.Mutex
	offer []byte
	reply []byte
}

func (c *offerCache) decide(msg []byte, open func([]byte) ([]byte, error)) (reply []byte, reused bool, refused bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.offer != nil {
		if string(c.offer) == string(msg) {
			return append([]byte(nil), c.reply...), true, false
		}
		return nil, false, true
	}
	out, err := open(msg)
	if err != nil {
		return nil, false, true
	}
	c.offer = append([]byte(nil), msg...)
	c.reply = append([]byte(nil), out...)
	return append([]byte(nil), c.reply...), false, false
}
