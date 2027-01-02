package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Aryagorjipour/surface/pkg/session"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-isatty"
)

func stdinTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	return isatty.IsTerminal(f.Fd())
}

func discardWhenTerminal(stderr io.Writer, stderrIsTerminal bool) io.Writer {
	if stderrIsTerminal || stderr == nil {
		return io.Discard
	}
	return stderr
}

func (a *app) note(m tea.Msg) {
	if a == nil || a.deskCh == nil {
		return
	}
	select {
	case a.deskCh <- m:
	case <-a.ctx.Done():
	}
}

func (a *app) markPhase(p phase) {
	a.note(note{kind: notePhase, phase: p})
}

func lineText(args ...any) string {
	return strings.TrimSuffix(fmt.Sprintln(args...), "\n")
}

func (a *app) println(args ...any) {
	if a != nil && a.deskCh != nil {
		a.note(note{kind: noteText, text: lineText(args...)})
		return
	}
	fmt.Println(sanitizeArgs(args)...)
}

func (a *app) lobbyLog(text string) {
	if a != nil && a.deskCh != nil {
		a.note(note{kind: noteLobby, text: text})
		return
	}
	fmt.Println(sanitizeDisplay(text))
}

func (a *app) confirm(text string) {
	if a != nil && a.deskCh != nil {
		a.note(note{kind: noteToast, level: toastSuccess, text: text})
		return
	}
	fmt.Println(sanitizeDisplay(text))
}

func sanitizeArgs(args []any) []any {
	out := make([]any, len(args))
	for i, arg := range args {
		if s, ok := arg.(string); ok {
			out[i] = sanitizeDisplay(s)
			continue
		}
		out[i] = arg
	}
	return out
}

func (a *app) serveDesk(in io.Reader, out io.Writer) error {
	s := newScreen(a)
	opts := []tea.ProgramOption{tea.WithAltScreen(), tea.WithMouseCellMotion()}
	if f, ok := in.(*os.File); ok {
		opts = append(opts, tea.WithInput(f))
	}
	if f, ok := out.(*os.File); ok {
		opts = append(opts, tea.WithOutput(f))
	}
	prog := tea.NewProgram(s, opts...)
	go func() {
		for msg := range a.deskCh {
			prog.Send(msg)
		}
	}()
	_, err := prog.Run()
	return err
}

func (a *app) acceptRequest(id string) error {
	if id == "" {
		a.println("usage: accept <request-id>")
		return errors.New("usage")
	}
	a.initRegistry()
	if a.registry.AtCapacity() {
		a.println("new chats are blocked")
		return ErrAtCapacity
	}
	if err := a.ensureIdentity(); err != nil {
		a.println("accept error:", err)
		return err
	}
	from := a.callerFor(id)
	ident := a.peerPublic(id)
	if ident == "" {
		ident = from
	}
	if err := a.checkPeerPin(from, ident); err != nil {
		a.println("accept error:", err)
		return err
	}
	pub, err := session.ParsePublic(ident)
	if err != nil {
		a.println("accept error:", err)
		return err
	}
	if err := a.postAction(id, "accept"); err != nil {
		a.println("accept error:", err)
		return err
	}
	key, err := session.DeriveHandshakeKey(a.identity, pub, id)
	if err != nil {
		a.println("accept error:", err)
		return err
	}
	callerID := ident
	targetID := session.PublicText(a.identity.PublicKey())
	a.saveHandshakeIDs(id, callerID, targetID)
	a.gate.Remember(id, from, a.peerKey(), callerID, targetID, key)
	a.say("accepted — waiting for peer to dial")
	a.note(note{kind: noteClear, id: id})
	go func() {
		_ = a.attempt(false, "", id, from, a.peerKey(), key)
	}()
	return nil
}

func (a *app) rejectRequest(id string) error {
	if id == "" {
		a.println("usage: reject <request-id>")
		return errors.New("usage")
	}
	if err := a.postAction(id, "reject"); err != nil {
		a.println("reject error:", err)
		return err
	}
	a.say("rejected")
	a.note(note{kind: noteClear, id: id})
	return nil
}
