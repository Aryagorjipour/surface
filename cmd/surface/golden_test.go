package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"
)

func goldenScreen(width, height int, ascii, noColor bool) screen {
	s := newScreen(nil)
	s.width, s.height = width, height
	s.ascii = ascii
	s.noColor = noColor
	s.snap.ownKey = "Q2x7Lm9pR4tV8sN1cB6yH3kD5fG0jA2eU7wZ9xP4qTs"
	s.snap.connected = true
	s.snap.connectorURL = "https://a.example.com"
	return s
}

func TestGoldenLayouts(t *testing.T) {
	lipgloss.SetColorProfile(termenv.Ascii)
	sizes := [][2]int{{80, 24}, {46, 13}, {40, 10}, {39, 9}}
	modes := []struct {
		name    string
		ascii   bool
		noColor bool
	}{
		{"color", false, false},
		{"nocolor", false, true},
		{"ascii", true, true},
	}
	dir := filepath.Join("testdata", "golden")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, size := range sizes {
		for _, mode := range modes {
			s := goldenScreen(size[0], size[1], mode.ascii, mode.noColor)
			view := s.View()
			plain := ansi.Strip(view)
			if mode.noColor && strings.Contains(view, "\x1b[") {
				t.Fatalf("%dx%d %s color %q", size[0], size[1], mode.name, view)
			}
			lines := strings.Split(plain, "\n")
			if len(lines) != size[1] {
				t.Fatalf("%dx%d %s lines %d", size[0], size[1], mode.name, len(lines))
			}
			if size[0] >= 40 && size[1] >= 10 {
				for i, line := range lines {
					if displayWidth(line) != size[0] {
						t.Fatalf("%dx%d %s line %d width %d %q", size[0], size[1], mode.name, i, displayWidth(line), line)
					}
				}
			}
			name := filepath.Join(dir, mode.name+"_"+itoa(size[0])+"x"+itoa(size[1])+".golden")
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err := os.WriteFile(name, []byte(plain), 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			want, err := os.ReadFile(name)
			if err != nil {
				t.Fatalf("missing golden %s: %v", name, err)
			}
			if string(want) != plain {
				t.Fatalf("golden mismatch %s\n got:\n%s\nwant:\n%s", name, plain, want)
			}
		}
	}
}

func TestGoldenHelpAndTooSmall(t *testing.T) {
	s := goldenScreen(80, 24, false, true)
	s, _, _ = reduce(s, key("?"))
	plain := ansi.Strip(s.View())
	if !strings.Contains(plain, "Help") || !strings.Contains(plain, "[x]") {
		t.Fatalf("help %q", plain)
	}
	s = goldenScreen(39, 9, false, true)
	plain = ansi.Strip(s.View())
	if !strings.Contains(plain, "Need at least 40x10.") {
		t.Fatalf("small %q", plain)
	}
}
