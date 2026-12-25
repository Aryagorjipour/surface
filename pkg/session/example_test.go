package session_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
)

func Example() {
	alice, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	bob, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	aliceID := session.PublicText(alice.PublicKey())
	bobID := session.PublicText(bob.PublicKey())
	const requestID = "req-example"
	aliceKey, err := session.DeriveHandshakeKey(alice, bob.PublicKey(), requestID)
	if err != nil {
		panic(err)
	}
	bobKey, err := session.DeriveHandshakeKey(bob, alice.PublicKey(), requestID)
	if err != nil {
		panic(err)
	}

	dialerEnd, listenerEnd := transport.Pipe()
	defer func() { _ = dialerEnd.Close() }()
	defer func() { _ = listenerEnd.Close() }()
	ctx := context.Background()

	listenerDone := make(chan []string, 1)
	go func() {
		offer, err := listenerEnd.Read(ctx)
		if err != nil {
			panic(err)
		}
		reply, listener, err := session.AcceptOffer(offer, requestID, aliceID, bobID, aliceID, bobID, bobKey, false)
		if err != nil {
			panic(err)
		}
		if err := listenerEnd.Write(ctx, reply); err != nil {
			panic(err)
		}
		var lines []string
		for i := 0; i < 2; i++ {
			frame, err := listenerEnd.Read(ctx)
			if err != nil {
				panic(err)
			}
			text, display, err := session.Open(listener, frame)
			if err != nil || !display {
				panic(fmt.Sprintf("listener open %q %v %v", text, display, err))
			}
			lines = append(lines, "listener: "+text)
			out, err := session.Seal(listener, fmt.Sprintf("listener-%d", i+1), session.Highest(listener))
			if err != nil {
				panic(err)
			}
			if err := listenerEnd.Write(ctx, out); err != nil {
				panic(err)
			}
		}
		listenerDone <- lines
	}()

	offer, hs, err := session.Offer(requestID, aliceID, bobID, aliceID, bobID, aliceKey)
	if err != nil {
		panic(err)
	}
	if err := dialerEnd.Write(ctx, offer); err != nil {
		panic(err)
	}
	reply, err := dialerEnd.Read(ctx)
	if err != nil {
		panic(err)
	}
	dialer, err := session.FinishOffer(reply, hs)
	if err != nil {
		panic(err)
	}
	for i := 0; i < 2; i++ {
		frame, err := session.Seal(dialer, fmt.Sprintf("dialer-%d", i+1), session.Highest(dialer))
		if err != nil {
			panic(err)
		}
		if err := dialerEnd.Write(ctx, frame); err != nil {
			panic(err)
		}
		got, err := dialerEnd.Read(ctx)
		if err != nil {
			panic(err)
		}
		text, display, err := session.Open(dialer, got)
		if err != nil || !display {
			panic(fmt.Sprintf("dialer open %q %v %v", text, display, err))
		}
		fmt.Println("dialer:", text)
	}
	for _, line := range <-listenerDone {
		fmt.Println(line)
	}
	// Output:
	// dialer: listener-1
	// dialer: listener-2
	// listener: dialer-1
	// listener: dialer-2
}
