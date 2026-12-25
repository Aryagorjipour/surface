package main

import (
	"github.com/Aryagorjipour/surface/internal/transportadapters"
	"github.com/Aryagorjipour/surface/pkg/transport"
	"github.com/coder/websocket"
)

func wrapWS(c *websocket.Conn) transport.Transport {
	return transportadapters.WrapWebSocket(c)
}
