//go:build unix

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPTYDeskHelpResizeAndQuit(t *testing.T) {
	base, _ := startChannelConnector(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "surface")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Dir = "."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %v %s", err, out)
	}
	create := exec.Command(bin, "channel", base, "ptyuser", "keypackage")
	create.Dir = dir
	if out, err := create.CombinedOutput(); err != nil {
		t.Fatalf("keypackage %v %s", err, out)
	}
	create = exec.Command(bin, "channel", base, "ptyuser", "create", "group", "crew", "Crew")
	create.Dir = dir
	if out, err := create.CombinedOutput(); err != nil {
		t.Fatalf("create %v %s", err, out)
	}
	master, slave, err := openPTY(80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = master.Close() }()
	defer func() { _ = slave.Close() }()
	cmd := exec.Command(bin, base, "ptyuser", "127.0.0.1:19001")
	cmd.Dir = dir
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.Env = append(os.Environ(), "TERM=xterm-256color", "LANG=C.UTF-8")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	pty := newPTYReader(master)
	got := pty.wait(t, "X25519", 8*time.Second)
	if !strings.Contains(got, "Lobby") {
		t.Fatalf("start %q", got)
	}
	got = pty.wait(t, "Crew", 6*time.Second)
	if !strings.Contains(got, "Crew") {
		t.Fatalf("channel list %q", got)
	}
	if _, err := master.Write([]byte("?")); err != nil {
		t.Fatal(err)
	}
	got = pty.wait(t, "Navigation", 4*time.Second)
	if !strings.Contains(got, "Navigation") {
		t.Fatalf("help %q", got)
	}
	if _, err := master.Write([]byte{0x1b}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := master.Write([]byte("j")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := master.Write([]byte("\r")); err != nil {
		t.Fatal(err)
	}
	got = pty.wait(t, "MLS-classical", 6*time.Second)
	if !strings.Contains(got, "MLS-classical") {
		t.Fatalf("channel %q", got)
	}
	if _, err := master.Write([]byte{0x1b}); err != nil {
		t.Fatal(err)
	}
	_ = setWinsize(master, 46, 13)
	_ = cmd.Process.Signal(syscall.SIGWINCH)
	_ = setWinsize(master, 39, 9)
	_ = cmd.Process.Signal(syscall.SIGWINCH)
	got = pty.wait(t, "too small", 4*time.Second)
	if !strings.Contains(strings.ToLower(got), "too small") {
		t.Fatalf("resize %q", got)
	}
	_ = setWinsize(master, 80, 24)
	if _, err := master.Write([]byte{0x03}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("quit timeout")
	}
}

func openPTY(width, height int) (*os.File, *os.File, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	slave, err := os.OpenFile("/dev/pts/"+itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	if err := setWinsize(master, width, height); err != nil {
		_ = master.Close()
		_ = slave.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

func setWinsize(f *os.File, width, height int) error {
	return unix.IoctlSetWinsize(int(f.Fd()), unix.TIOCSWINSZ, &unix.Winsize{
		Col: uint16(width),
		Row: uint16(height),
	})
}

type ptyReader struct {
	ch  chan []byte
	buf strings.Builder
}

func newPTYReader(f *os.File) *ptyReader {
	r := &ptyReader{ch: make(chan []byte, 16)}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := f.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				r.ch <- cp
			}
			if err != nil {
				return
			}
		}
	}()
	return r
}

func (r *ptyReader) wait(t *testing.T, needle string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(strings.ToLower(r.buf.String()), strings.ToLower(needle)) {
			return r.buf.String()
		}
		select {
		case data := <-r.ch:
			r.buf.Write(data)
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("timeout waiting for %q in %q", needle, r.buf.String())
	return r.buf.String()
}
