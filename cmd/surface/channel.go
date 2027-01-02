package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/mls"
	"github.com/Aryagorjipour/surface/pkg/session"
)

var (
	errChannelUsage = errors.New("usage: channel keypackage | create <group|broadcast> <id> [label] | list | info <id> | invite <id> <key> | sync [id] | send <id> <text> | read <id> | remove <id> <key> | promote <id> <key> | demote <id> <key>")
	errChannelID    = errors.New("channel id must be one path segment")
)

func validChannelID(id string) bool {
	if id == "" || id != filepath.Base(id) || strings.ContainsAny(id, " \t\n/") {
		return false
	}
	return true
}

func parseChannelMode(raw string) (mls.Mode, error) {
	switch mls.Mode(raw) {
	case mls.ModeGroup, mls.ModeBroadcast:
		return mls.Mode(raw), nil
	default:
		return "", errChannelUsage
	}
}

func identityText(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (a *app) handleChannel(rest []string) error {
	if err := a.runChannel(rest); err != nil {
		if err != errKeyChanged {
			a.println("channel error:", err)
		}
	}
	return nil
}

func (a *app) runChannel(rest []string) error {
	if len(rest) == 0 {
		return errChannelUsage
	}
	if err := a.ensureIdentity(); err != nil {
		return err
	}
	id := channelLockID(rest)
	if rest[0] == "sync" && (len(rest) == 1) {
		return a.runChannelLocked(rest)
	}
	return a.withChannelLock(id, func() error {
		return a.runChannelLocked(rest)
	})
}

func channelLockID(rest []string) string {
	if len(rest) == 0 {
		return ""
	}
	switch rest[0] {
	case "create":
		if len(rest) > 2 {
			return rest[2]
		}
	case "info", "invite", "sync", "send", "read", "remove", "promote", "demote":
		if len(rest) > 1 {
			return rest[1]
		}
	}
	return rest[0]
}

func (a *app) runChannelLocked(rest []string) error {
	switch rest[0] {
	case "keypackage":
		return a.publishChannelKeyPackage()
	case "create":
		return a.createChannelCmd(rest[1:])
	case "list":
		return a.listChannelsCmd()
	case "info":
		return a.infoChannelCmd(rest[1:])
	case "invite":
		return a.inviteChannelCmd(rest[1:])
	case "sync":
		return a.syncChannelCmd(rest[1:])
	case "send":
		return a.sendChannelCmd(rest[1:])
	case "read":
		return a.readChannelCmd(rest[1:])
	case "remove":
		return a.removeChannelCmd(rest[1:])
	case "promote":
		return a.promoteChannelCmd(rest[1:], true)
	case "demote":
		return a.promoteChannelCmd(rest[1:], false)
	default:
		return errChannelUsage
	}
}

func (a *app) createChannelCmd(rest []string) error {
	if len(rest) < 2 || len(rest) > 3 {
		return errChannelUsage
	}
	mode, err := parseChannelMode(rest[0])
	if err != nil {
		return err
	}
	label := ""
	if len(rest) == 3 {
		label = rest[2]
	}
	return a.createChannel(rest[1], mode, label)
}

func (a *app) infoChannelCmd(rest []string) error {
	if len(rest) != 1 {
		return errChannelUsage
	}
	return a.printChannelInfo(rest[0])
}

func (a *app) inviteChannelCmd(rest []string) error {
	if len(rest) != 2 {
		return errChannelUsage
	}
	return a.inviteChannel(rest[0], rest[1])
}

func (a *app) syncChannelCmd(rest []string) error {
	if len(rest) > 1 {
		return errChannelUsage
	}
	id := ""
	if len(rest) == 1 {
		id = rest[0]
	}
	return a.syncChannels(id)
}

func (a *app) sendChannelCmd(rest []string) error {
	if len(rest) < 2 {
		return errChannelUsage
	}
	return a.sendChannel(rest[0], strings.Join(rest[1:], " "))
}

func (a *app) readChannelCmd(rest []string) error {
	if len(rest) != 1 {
		return errChannelUsage
	}
	return a.readChannel(rest[0])
}

func (a *app) removeChannelCmd(rest []string) error {
	if len(rest) != 2 {
		return errChannelUsage
	}
	return a.removeChannelMember(rest[0], rest[1])
}

func (a *app) promoteChannelCmd(rest []string, promote bool) error {
	if len(rest) != 2 {
		return errChannelUsage
	}
	return a.setChannelPublisher(rest[0], rest[1], promote)
}

func (a *app) publishChannelKeyPackage() error {
	_, err := a.ensureChannelKeyPackage(true)
	if err != nil {
		return err
	}
	a.confirm("keypackage published")
	return nil
}

func (a *app) ensureChannelKeyPackage(force bool) (*mls.KeyPackage, error) {
	file, err := a.loadChannelFile()
	if err != nil {
		return nil, err
	}
	if !force && file.KeyPackage != nil {
		kp, err := loadKeyPackage(a.sessionID, file.KeyPackage)
		if err == nil {
			return kp, nil
		}
	}
	kp, err := mls.NewKeyPackage(a.sessionID)
	if err != nil {
		return nil, err
	}
	c, err := a.connector()
	if err != nil {
		return nil, err
	}
	if err := c.PutKeyPackage(a.requestCtx(), kp.Bytes()); err != nil {
		return nil, mapClientErr(err)
	}
	stored, err := storeKeyPackage(kp)
	if err != nil {
		return nil, err
	}
	file.KeyPackage = stored
	if err := a.saveChannelFile(file); err != nil {
		return nil, err
	}
	return kp, nil
}

func (a *app) createChannel(id string, mode mls.Mode, label string) error {
	if !validChannelID(id) {
		return errChannelID
	}
	if _, err := a.ensureChannelKeyPackage(false); err != nil {
		return err
	}
	file, err := a.loadChannelFile()
	if err != nil {
		return err
	}
	if _, exists := file.Channels[id]; exists {
		return errors.New("channel exists")
	}
	ch, _, err := mls.CreateChannel(a.sessionID, mode, []byte(id))
	if err != nil {
		return err
	}
	c, err := a.connector()
	if err != nil {
		return err
	}
	var publishers []string
	if mode == mls.ModeBroadcast {
		publishers = []string{a.peerKey()}
	}
	if _, err := c.CreateDSChannel(a.requestCtx(), id, string(mode), publishers); err != nil {
		return mapClientErr(err)
	}
	stored, err := storeChannel(ch, storedChannel{Label: label, Mode: string(mode)})
	if err != nil {
		return err
	}
	file.Channels[id] = stored
	if err := a.saveChannelFile(file); err != nil {
		return err
	}
	a.confirm("created " + id + " " + string(mode))
	if a.deskCh != nil {
		a.note(note{kind: noteChannel, id: id})
	}
	return nil
}

func (a *app) listChannelsCmd() error {
	file, err := a.loadChannelFile()
	if err != nil {
		return err
	}
	if len(file.Channels) == 0 {
		a.lobbyLog("(no channels)")
		return nil
	}
	ids := make([]string, 0, len(file.Channels))
	for id := range file.Channels {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		ch := file.Channels[id]
		label := ch.Label
		if label == "" {
			label = "-"
		}
		state := "active"
		if ch.Removed {
			state = "removed"
		}
		a.lobbyLog(id + " " + ch.Mode + " " + label + " " + state)
	}
	return nil
}

func (a *app) printChannelInfo(id string) error {
	if !validChannelID(id) {
		return errChannelID
	}
	c, err := a.connector()
	if err != nil {
		return err
	}
	info, err := c.GetDSChannel(a.requestCtx(), id)
	if err != nil {
		return mapClientErr(err)
	}
	a.println("channel", info.ID, info.Mode, "epoch", info.Epoch, "owner", info.Owner)
	pubs := map[string]struct{}{}
	for _, p := range info.Publishers {
		pubs[p] = struct{}{}
	}
	for _, m := range info.Members {
		role := "member"
		if m.Identity == info.Owner {
			role = "admin"
		}
		if info.Mode == string(mls.ModeBroadcast) {
			if _, ok := pubs[m.Identity]; ok {
				role += ",publisher"
			} else {
				role += ",subscriber"
			}
		}
		a.println(m.Identity, "leaf", m.Leaf, role)
	}
	a.println("crypto MLS-classical MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
	self := a.peerKey()
	for _, m := range info.Members {
		if m.Identity == self {
			continue
		}
		state := "unverified"
		if _, ok := a.pendingForPeer(m.Identity); ok {
			state = "key changed"
		} else if a.identity != nil {
			if peer, err := session.ParsePublic(m.Identity); err == nil {
				if fp, err := session.SafetyNumber(a.identity.PublicKey().Bytes(), peer.Bytes()); err == nil && a.safetyVerified(m.Identity, fp.Display) {
					state = "verified"
				}
			}
		}
		a.println("member", m.Identity, state)
	}
	if a.deskCh != nil {
		a.note(note{kind: noteDetails, id: channelItemID(id)})
	}
	return nil
}

func (a *app) inviteChannel(id, peer string) error {
	if !validChannelID(id) {
		return errChannelID
	}
	if !session.ValidPublic(peer) {
		return errBadPeerKey
	}
	if _, err := a.ensureChannelKeyPackage(false); err != nil {
		return err
	}
	file, ch, stored, err := a.openLocalChannel(id)
	if err != nil {
		return err
	}
	c, err := a.connector()
	if err != nil {
		return err
	}
	kp, err := c.GetKeyPackage(a.requestCtx(), peer)
	if err != nil {
		return mapClientErr(err)
	}
	if err := ch.Invite(kp); err != nil {
		return err
	}
	hs, err := ch.Commit()
	if err != nil {
		return err
	}
	if err := c.PutHandshake(a.requestCtx(), id, hs.Commit, ""); err != nil {
		return mapClientErr(err)
	}
	if len(hs.Welcome) > 0 {
		if err := c.PutHandshake(a.requestCtx(), id, hs.Welcome, peer); err != nil {
			return mapClientErr(err)
		}
	}
	next, err := storeChannel(ch, stored)
	if err != nil {
		return err
	}
	if err := a.bumpHandshakeCursor(&next, id); err != nil {
		return err
	}
	file.Channels[id] = next
	if err := a.saveChannelFile(file); err != nil {
		return err
	}
	a.confirm("invited " + peer + " to " + id)
	return nil
}

func (a *app) syncChannels(id string) error {
	if id != "" {
		if !validChannelID(id) {
			return errChannelID
		}
		if err := a.syncOneChannel(id); err != nil {
			return err
		}
		a.confirm("synced " + id)
		if a.deskCh != nil {
			a.note(note{kind: noteChannel, id: id})
		}
		return nil
	}
	file, err := a.loadChannelFile()
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(file.Channels))
	for channelID := range file.Channels {
		ids = append(ids, channelID)
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		a.lobbyLog("(no channels)")
		return nil
	}
	for _, channelID := range ids {
		if err := a.withChannelLock(channelID, func() error { return a.syncOneChannel(channelID) }); err != nil {
			return err
		}
		a.confirm("synced " + channelID)
		if a.deskCh != nil {
			a.note(note{kind: noteChannel, id: channelID})
		}
	}
	return nil
}

func (a *app) syncOneChannel(id string) error {
	if _, err := a.ensureChannelKeyPackage(false); err != nil {
		return err
	}
	file, err := a.loadChannelFile()
	if err != nil {
		return err
	}
	stored := file.Channels[id]
	c, err := a.connector()
	if err != nil {
		return err
	}
	hs, _, err := c.GetHandshake(a.requestCtx(), id, stored.HandshakeAfter)
	if err != nil {
		if stored.Group != "" && (errors.Is(err, connectorclient.ErrForbidden) || errors.Is(err, connectorclient.ErrNotFound)) {
			stored.Removed = true
			stored.Group = ""
			file.Channels[id] = stored
			if saveErr := a.saveChannelFile(file); saveErr != nil {
				return saveErr
			}
			return mls.ErrRemoved
		}
		return mapClientErr(err)
	}
	var ch *mls.Channel
	if stored.Group != "" && !stored.Removed {
		ch, err = loadChannel(a.sessionID, stored)
		if err != nil {
			return err
		}
	}
	for _, row := range hs {
		if row.ID > stored.HandshakeAfter {
			stored.HandshakeAfter = row.ID
		}
		switch row.Kind {
		case string(mls.KindWelcome):
			if row.Recipient != "" && row.Recipient != a.peerKey() {
				continue
			}
			if ch != nil {
				continue
			}
			kp, err := loadKeyPackage(a.sessionID, file.KeyPackage)
			if err != nil {
				return err
			}
			joined, err := mls.JoinChannel(a.sessionID, kp, row.Blob)
			if err != nil {
				return err
			}
			if string(joined.ID()) != id {
				return mls.ErrInvalid
			}
			ch = joined
			file.KeyPackage = nil
			if err := a.ensureChannelKeyPackageInto(&file); err != nil {
				return err
			}
		case string(mls.KindCommit):
			if ch == nil {
				continue
			}
			if info, err := mls.Inspect(row.Blob); err == nil && info.Epoch < ch.Epoch() {
				continue
			}
			if err := ch.ApplyCommit(row.Blob); err != nil {
				if errors.Is(err, mls.ErrRemoved) {
					stored.Removed = true
					stored.Group = ""
					ch = nil
					continue
				}
				return err
			}
		}
	}
	if ch != nil {
		msgs, err := c.GetChannelMessages(a.requestCtx(), id, stored.MessageAfter)
		if err != nil {
			return mapClientErr(err)
		}
		for _, row := range msgs {
			if row.ID > stored.MessageAfter {
				stored.MessageAfter = row.ID
			}
			if seenMessage(stored.Seen, row.ID) {
				continue
			}
			plain, sender, err := ch.Receive(row.Blob)
			if err != nil {
				if errors.Is(err, mls.ErrNotPublisher) || errors.Is(err, mls.ErrOwnMessage) {
					stored.Seen = append(stored.Seen, row.ID)
					continue
				}
				if info, inspectErr := mls.Inspect(row.Blob); inspectErr == nil && info.Epoch < ch.Epoch() {
					stored.Seen = append(stored.Seen, row.ID)
					continue
				}
				return err
			}
			stored.Seen = append(stored.Seen, row.ID)
			stored.Messages = append(stored.Messages, storedMessage{
				Seq:    row.ID,
				Sender: identityText(sender),
				Text:   string(plain),
			})
		}
		next, err := storeChannel(ch, stored)
		if err != nil {
			return err
		}
		stored = next
	}
	file.Channels[id] = stored
	return a.saveChannelFile(file)
}

func (a *app) ensureChannelKeyPackageInto(file *channelFile) error {
	if file.KeyPackage != nil {
		if _, err := loadKeyPackage(a.sessionID, file.KeyPackage); err == nil {
			return nil
		}
	}
	kp, err := mls.NewKeyPackage(a.sessionID)
	if err != nil {
		return err
	}
	c, err := a.connector()
	if err != nil {
		return err
	}
	if err := c.PutKeyPackage(a.requestCtx(), kp.Bytes()); err != nil {
		return mapClientErr(err)
	}
	stored, err := storeKeyPackage(kp)
	if err != nil {
		return err
	}
	file.KeyPackage = stored
	return nil
}

func (a *app) sendChannel(id, text string) error {
	if !validChannelID(id) {
		return errChannelID
	}
	if text == "" {
		return errChannelUsage
	}
	if pending := a.pendingForChannel(id); len(pending) > 0 {
		_ = a.refuseBlockedSend(blockedDisplayNames(deskSnapshot{labels: a.labels}, pending))
		return errKeyChanged
	}
	if err := a.syncOneChannel(id); err != nil {
		return err
	}
	file, ch, stored, err := a.openLocalChannel(id)
	if err != nil {
		return err
	}
	blob, err := ch.Send([]byte(text))
	if err != nil {
		return err
	}
	c, err := a.connector()
	if err != nil {
		return err
	}
	if err := c.PutChannelMessage(a.requestCtx(), id, blob); err != nil {
		return mapClientErr(err)
	}
	next, err := storeChannel(ch, stored)
	if err != nil {
		return err
	}
	if err := a.bumpMessageCursor(&next, id); err != nil {
		return err
	}
	next.Messages = append(next.Messages, storedMessage{
		Sender: a.peerKey(),
		Text:   text,
	})
	file.Channels[id] = next
	if err := a.saveChannelFile(file); err != nil {
		return err
	}
	a.confirm("sent " + id)
	if a.deskCh != nil {
		a.note(note{kind: noteChannel, id: id})
	}
	return nil
}

func (a *app) readChannel(id string) error {
	if !validChannelID(id) {
		return errChannelID
	}
	if err := a.syncOneChannel(id); err != nil {
		file, loadErr := a.loadChannelFile()
		if loadErr != nil || !file.Channels[id].Removed {
			return err
		}
	}
	file, err := a.loadChannelFile()
	if err != nil {
		return err
	}
	stored, ok := file.Channels[id]
	if !ok {
		return errors.New("unknown channel")
	}
	if a.deskCh != nil {
		a.note(note{kind: noteChannel, id: id})
		return nil
	}
	if len(stored.Messages) == 0 {
		a.println("(no messages)")
		return nil
	}
	for _, msg := range stored.Messages {
		a.println(msg.Sender, msg.Text)
	}
	return nil
}

func (a *app) removeChannelMember(id, peer string) error {
	if !validChannelID(id) {
		return errChannelID
	}
	pub, err := session.ParsePublic(peer)
	if err != nil {
		return errBadPeerKey
	}
	if err := a.syncOneChannel(id); err != nil {
		return err
	}
	file, ch, stored, err := a.openLocalChannel(id)
	if err != nil {
		return err
	}
	if err := ch.Remove(pub.Bytes()); err != nil {
		return err
	}
	hs, err := ch.Commit()
	if err != nil {
		return err
	}
	c, err := a.connector()
	if err != nil {
		return err
	}
	if err := c.PutHandshake(a.requestCtx(), id, hs.Commit, ""); err != nil {
		return mapClientErr(err)
	}
	next, err := storeChannel(ch, stored)
	if err != nil {
		return err
	}
	if err := a.bumpHandshakeCursor(&next, id); err != nil {
		return err
	}
	file.Channels[id] = next
	if err := a.saveChannelFile(file); err != nil {
		return err
	}
	a.confirm("removed " + peer + " from " + id)
	return nil
}

func (a *app) setChannelPublisher(id, peer string, promote bool) error {
	if !validChannelID(id) {
		return errChannelID
	}
	if !session.ValidPublic(peer) {
		return errBadPeerKey
	}
	if err := a.syncOneChannel(id); err != nil {
		return err
	}
	file, ch, stored, err := a.openLocalChannel(id)
	if err != nil {
		return err
	}
	state, err := ch.State()
	if err != nil {
		return err
	}
	if state.Mode != mls.ModeBroadcast {
		return errors.New("broadcast channel required")
	}
	want, err := session.ParsePublic(peer)
	if err != nil {
		return errBadPeerKey
	}
	nextPubs := make([][]byte, 0, len(state.Publishers)+1)
	found := false
	for _, pub := range state.Publishers {
		if bytes.Equal(pub, want.Bytes()) {
			found = true
			if !promote {
				continue
			}
		}
		nextPubs = append(nextPubs, pub)
	}
	if promote && !found {
		nextPubs = append(nextPubs, want.Bytes())
	}
	if err := ch.SetPublishers(nextPubs); err != nil {
		return err
	}
	hs, err := ch.Commit()
	if err != nil {
		return err
	}
	c, err := a.connector()
	if err != nil {
		return err
	}
	if err := c.PutHandshake(a.requestCtx(), id, hs.Commit, ""); err != nil {
		return mapClientErr(err)
	}
	next, err := storeChannel(ch, stored)
	if err != nil {
		return err
	}
	if err := a.bumpHandshakeCursor(&next, id); err != nil {
		return err
	}
	file.Channels[id] = next
	if err := a.saveChannelFile(file); err != nil {
		return err
	}
	if promote {
		a.confirm("promoted " + peer + " on " + id)
	} else {
		a.confirm("demoted " + peer + " on " + id)
	}
	return nil
}

func (a *app) bumpMessageCursor(stored *storedChannel, id string) error {
	if stored == nil {
		return errChannelFile
	}
	c, err := a.connector()
	if err != nil {
		return err
	}
	rows, err := c.GetChannelMessages(a.requestCtx(), id, stored.MessageAfter)
	if err != nil {
		return mapClientErr(err)
	}
	for _, row := range rows {
		if row.ID > stored.MessageAfter {
			stored.MessageAfter = row.ID
		}
		if !seenMessage(stored.Seen, row.ID) {
			stored.Seen = append(stored.Seen, row.ID)
		}
	}
	return nil
}

func (a *app) bumpHandshakeCursor(stored *storedChannel, id string) error {
	if stored == nil {
		return errChannelFile
	}
	c, err := a.connector()
	if err != nil {
		return err
	}
	rows, _, err := c.GetHandshake(a.requestCtx(), id, stored.HandshakeAfter)
	if err != nil {
		return mapClientErr(err)
	}
	for _, row := range rows {
		if row.ID > stored.HandshakeAfter {
			stored.HandshakeAfter = row.ID
		}
	}
	return nil
}

func (a *app) openLocalChannel(id string) (channelFile, *mls.Channel, storedChannel, error) {
	file, err := a.loadChannelFile()
	if err != nil {
		return channelFile{}, nil, storedChannel{}, err
	}
	stored, ok := file.Channels[id]
	if !ok {
		return channelFile{}, nil, storedChannel{}, errors.New("unknown channel")
	}
	ch, err := loadChannel(a.sessionID, stored)
	if err != nil {
		return channelFile{}, nil, storedChannel{}, err
	}
	return file, ch, stored, nil
}
