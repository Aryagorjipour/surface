package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

func runChannelCLI(args []string, lookup func(string) (string, bool), logger *slog.Logger) error {
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	if len(args) < 3 {
		return errors.New("usage: surface channel <connector-url> <my-key> <verb> [args]")
	}
	identity, sessionID, err := loadSessionIdentity(lookup, args[1])
	if err != nil {
		return err
	}
	token, _ := lookup("SURFACE_CONNECTOR_TOKEN")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &app{
		base:      strings.TrimRight(args[0], "/"),
		myKey:     args[1],
		token:     strings.TrimSpace(token),
		logger:    logger,
		ctx:       ctx,
		cancel:    cancel,
		identity:  identity,
		sessionID: sessionID,
		out:       os.Stdout,
	}
	if err := a.runChannel(args[2:]); err != nil {
		return fmt.Errorf("channel error: %w", err)
	}
	return nil
}
