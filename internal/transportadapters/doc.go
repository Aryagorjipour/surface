// Package transportadapters wraps WebSocket, ICE, UDP punch, and relay
// connections as [github.com/Aryagorjipour/surface/pkg/transport.Transport].
//
// These adapters stay outside pkg/ so the public packages do not depend on
// coder/websocket or other concrete carriers.
package transportadapters
