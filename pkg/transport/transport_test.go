package transport

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestPipeRoundTrip(t *testing.T) {
	a, b := Pipe()
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	ctx := context.Background()
	if err := a.Write(ctx, []byte("from-a")); err != nil {
		t.Fatal(err)
	}
	got, err := b.Read(ctx)
	if err != nil || string(got) != "from-a" {
		t.Fatalf("b read %q %v", got, err)
	}
	if err := b.Write(ctx, []byte("from-b")); err != nil {
		t.Fatal(err)
	}
	got, err = a.Read(ctx)
	if err != nil || string(got) != "from-b" {
		t.Fatalf("a read %q %v", got, err)
	}
}

func TestPipeCopiesFrames(t *testing.T) {
	a, b := Pipe()
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	ctx := context.Background()
	frame := []byte("mutable")
	if err := a.Write(ctx, frame); err != nil {
		t.Fatal(err)
	}
	frame[0] = 'X'
	got, err := b.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("mutable")) {
		t.Fatalf("got %q", got)
	}
	got[0] = 'Y'
	if err := a.Write(ctx, []byte("second")); err != nil {
		t.Fatal(err)
	}
	again, err := b.Read(ctx)
	if err != nil || string(again) != "second" {
		t.Fatalf("second %q %v", again, err)
	}
}

func TestPipeCloseUnblocksRead(t *testing.T) {
	a, b := Pipe()
	ctx := context.Background()
	done := make(chan error, 1)
	go func() {
		_, err := b.Read(ctx)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("read after peer close: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("read stayed blocked after close")
	}
	if _, err := a.Read(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("local read after close: %v", err)
	}
	if err := a.Write(ctx, []byte("late")); !errors.Is(err, ErrClosed) {
		t.Fatalf("local write after close: %v", err)
	}
	if err := b.Write(ctx, []byte("late")); !errors.Is(err, ErrClosed) {
		t.Fatalf("peer write after close: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPipeDeliversQueuedFrameAfterPeerClose(t *testing.T) {
	a, b := Pipe()
	ctx := context.Background()
	if err := a.Write(ctx, []byte("queued")); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := b.Read(ctx)
	if err != nil || string(got) != "queued" {
		t.Fatalf("queued %q %v", got, err)
	}
	if _, err := b.Read(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("after drain: %v", err)
	}
}

func TestPipeContextCancel(t *testing.T) {
	a, b := Pipe()
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := a.Read(ctx)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled read: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled read stayed blocked")
	}
}

func TestPipeConcurrent(t *testing.T) {
	a, b := Pipe()
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	ctx := context.Background()
	const n = 32
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			if err := a.Write(ctx, []byte{byte(i)}); err != nil {
				t.Errorf("a write: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			if err := b.Write(ctx, []byte{byte(i + 100)}); err != nil {
				t.Errorf("b write: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			got, err := b.Read(ctx)
			if err != nil || len(got) != 1 {
				t.Errorf("b read %v %v", got, err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			got, err := a.Read(ctx)
			if err != nil || len(got) != 1 {
				t.Errorf("a read %v %v", got, err)
				return
			}
		}
	}()
	wg.Wait()
}
