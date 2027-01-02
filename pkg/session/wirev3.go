package session

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
)

const (
	kemEKSize = mlkem.EncapsulationKeySize1024
	kemCTSize = mlkem.CiphertextSize1024
	kemSSSize = mlkem.SharedKeySize

	labelConfirmV3 = "surface-confirm-v3"
	labelHybridV3  = "surface-hybrid-live-v3"
	labelDialerV3  = "surface-chain-dialer-v3"
	labelListenV3  = "surface-chain-listener-v3"
	labelResumeV3  = "surface-resume-v3"
)

func offerV3(requestID, callerKey, targetKey, callerID, targetID string, key HandshakeKey) ([]byte, *Handshake, error) {
	priv, eph, err := newEph()
	if err != nil {
		return nil, nil, err
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, err
	}
	return buildOfferV3(requestID, callerKey, targetKey, callerID, targetID, key, priv, eph, dk)
}

func offerV3Fixed(requestID, callerKey, targetKey, callerID, targetID string, key HandshakeKey, eph *ecdh.PrivateKey, kemSeed []byte) ([]byte, *Handshake, error) {
	if eph == nil {
		return nil, nil, ErrRefused
	}
	raw := eph.PublicKey().Bytes()
	if len(raw) != 32 {
		return nil, nil, ErrRefused
	}
	dk, err := mlkem.NewDecapsulationKey1024(kemSeed)
	if err != nil {
		return nil, nil, ErrRefused
	}
	return buildOfferV3(requestID, callerKey, targetKey, callerID, targetID, key, eph, raw, dk)
}

func buildOfferV3(requestID, callerKey, targetKey, callerID, targetID string, key HandshakeKey, priv *ecdh.PrivateKey, eph []byte, dk *mlkem.DecapsulationKey1024) ([]byte, *Handshake, error) {
	if dk == nil {
		return nil, nil, ErrRefused
	}
	kemEK := dk.EncapsulationKey().Bytes()
	if len(kemEK) != kemEKSize {
		return nil, nil, ErrRefused
	}
	msg := handshakeV3Offer(requestID, callerKey, targetKey, callerID, targetID, eph, kemEK, key)
	st := &Handshake{
		requestID: requestID,
		callerKey: callerKey,
		targetKey: targetKey,
		callerID:  callerID,
		targetID:  targetID,
		key:       key,
		priv:      priv,
		eph:       eph,
		wire:      WireVersionV3,
		kem:       dk,
		kemEK:     append([]byte(nil), kemEK...),
	}
	return msg, st, nil
}

func acceptOfferV3(msg []byte, requestID, callerKey, targetKey, callerID, targetID string, key HandshakeKey, alreadyAdmitted bool) ([]byte, *Session, error) {
	eph, kemEK, mac, err := splitOfferV3(msg)
	if err != nil {
		return nil, nil, err
	}
	offerTr := transcriptV3(typeOffer, requestID, callerKey, targetKey, callerID, targetID, eph, nil, kemEK, nil)
	sum := proofMAC(key[:], offerTr)
	if !hmac.Equal(sum, mac) {
		return nil, nil, ErrRefused
	}
	if alreadyAdmitted {
		return nil, nil, ErrRefused
	}
	ek, err := mlkem.NewEncapsulationKey1024(kemEK)
	if err != nil {
		return nil, nil, ErrRefused
	}
	priv, mine, err := newEph()
	if err != nil {
		return nil, nil, err
	}
	return acceptOfferV3Keys(requestID, callerKey, targetKey, callerID, targetID, key, eph, kemEK, ek, priv, mine, offerTr)
}

func acceptOfferV3Keys(requestID, callerKey, targetKey, callerID, targetID string, key HandshakeKey, dialerEph, kemEK []byte, ek *mlkem.EncapsulationKey1024, priv *ecdh.PrivateKey, mine, offerTr []byte) ([]byte, *Session, error) {
	ssX, err := sharedSecret(priv, dialerEph)
	if err != nil {
		return nil, nil, ErrRefused
	}
	defer clear(ssX)
	ssPQ, kemCT := ek.Encapsulate()
	defer clear(ssPQ)
	if len(kemCT) != kemCTSize || len(ssPQ) != kemSSSize {
		return nil, nil, ErrRefused
	}
	replyTr := transcriptV3(typeReply, requestID, callerKey, targetKey, callerID, targetID, dialerEph, mine, kemEK, kemCT)
	th := transcriptHash(offerTr, replyTr)
	confirm, err := confirmKey(ssX, ssPQ, key, th)
	if err != nil {
		return nil, nil, err
	}
	defer clear(confirm)
	sess, err := newSessionV3(dirListener, requestID, callerKey, targetKey, ssX, ssPQ, key, th)
	if err != nil {
		return nil, nil, err
	}
	reply := handshakeV3Reply(mine, kemCT, confirm, replyTr)
	return reply, sess, nil
}

func finishOfferV3(reply []byte, state *Handshake) (*Session, error) {
	if state == nil || state.kem == nil {
		return nil, ErrRefused
	}
	mine, kemCT, mac, err := splitReplyV3(reply)
	if err != nil {
		return nil, err
	}
	ssX, err := sharedSecret(state.priv, mine)
	if err != nil {
		return nil, ErrRefused
	}
	defer clear(ssX)
	ssPQ, err := state.kem.Decapsulate(kemCT)
	if err != nil {
		return nil, ErrV3Handshake
	}
	defer clear(ssPQ)
	offerTr := transcriptV3(typeOffer, state.requestID, state.callerKey, state.targetKey, state.callerID, state.targetID, state.eph, nil, state.kemEK, nil)
	replyTr := transcriptV3(typeReply, state.requestID, state.callerKey, state.targetKey, state.callerID, state.targetID, state.eph, mine, state.kemEK, kemCT)
	th := transcriptHash(offerTr, replyTr)
	confirm, err := confirmKey(ssX, ssPQ, state.key, th)
	if err != nil {
		return nil, err
	}
	defer clear(confirm)
	sum := proofMAC(confirm, replyTr)
	if !hmac.Equal(sum, mac) {
		return nil, ErrV3Handshake
	}
	return newSessionV3(dirDialer, state.requestID, state.callerKey, state.targetKey, ssX, ssPQ, state.key, th)
}

func handshakeV3Offer(requestID, callerKey, targetKey, callerID, targetID string, dialerEph, kemEK []byte, key HandshakeKey) []byte {
	body := append([]byte{typeOffer, WireVersionV3}, u16(requestID)...)
	body = append(body, u16(callerKey)...)
	body = append(body, dialerEph...)
	body = append(body, kemEK...)
	mac := proofMAC(key[:], transcriptV3(typeOffer, requestID, callerKey, targetKey, callerID, targetID, dialerEph, nil, kemEK, nil))
	return append(body, mac...)
}

func handshakeV3Reply(listenerEph, kemCT, confirm, replyTr []byte) []byte {
	body := append([]byte{typeReply, WireVersionV3}, listenerEph...)
	body = append(body, kemCT...)
	mac := proofMAC(confirm, replyTr)
	return append(body, mac...)
}

func transcriptV3(typ byte, requestID, callerKey, targetKey, callerID, targetID string, dialerEph, listenerEph, kemEK, kemCT []byte) []byte {
	var out []byte
	out = appendLen(out, []byte{typ})
	out = appendLen(out, []byte{WireVersionV3})
	out = appendLen(out, []byte(requestID))
	out = appendLen(out, []byte(callerKey))
	out = appendLen(out, []byte(targetKey))
	out = appendLen(out, []byte(callerID))
	out = appendLen(out, []byte(targetID))
	out = appendLen(out, dialerEph)
	out = appendLen(out, listenerEph)
	out = appendLen(out, kemEK)
	out = appendLen(out, kemCT)
	return out
}

func transcriptHash(offerTr, replyTr []byte) []byte {
	sum := sha256.Sum256(append(append([]byte(nil), offerTr...), replyTr...))
	return sum[:]
}

func confirmKey(ssX, ssPQ []byte, key HandshakeKey, th []byte) ([]byte, error) {
	ikm := hybridIKM(ssX, ssPQ)
	defer clear(ikm)
	info := appendLen(nil, []byte(labelConfirmV3))
	info = appendLen(info, th)
	return hkdf.Key(sha256.New, ikm, key[:], string(info), chainBytes)
}

func hybridIKM(ssX, ssPQ []byte) []byte {
	ikm := make([]byte, 0, len(ssX)+len(ssPQ))
	ikm = append(ikm, ssX...)
	ikm = append(ikm, ssPQ...)
	return ikm
}

func newSessionV3(sendDir byte, requestID, callerKey, targetKey string, ssX, ssPQ []byte, key HandshakeKey, th []byte) (*Session, error) {
	ikm := hybridIKM(ssX, ssPQ)
	defer clear(ikm)
	info := appendLen(nil, []byte(labelHybridV3))
	info = appendLen(info, th)
	info = appendLen(info, []byte(callerKey))
	info = appendLen(info, []byte(targetKey))
	root, err := hkdf.Key(sha256.New, ikm, key[:], string(info), chainBytes)
	if err != nil {
		return nil, err
	}
	defer clear(root)
	sendLabel, recvLabel := labelDialerV3, labelListenV3
	if sendDir == dirListener {
		sendLabel, recvLabel = recvLabel, sendLabel
	}
	send, err := derive(root, key[:], callerKey, targetKey, sendLabel)
	if err != nil {
		return nil, err
	}
	recv, err := derive(root, key[:], callerKey, targetKey, recvLabel)
	if err != nil {
		clear(send)
		return nil, err
	}
	resume, err := derive(root, key[:], callerKey, targetKey, labelResumeV3)
	if err != nil {
		clear(send)
		clear(recv)
		return nil, err
	}
	return &Session{
		request:  requestID,
		caller:   callerKey,
		target:   targetKey,
		sendDir:  sendDir,
		send:     send,
		recv:     recv,
		resume:   resume,
		nextSend: 1,
		nextRecv: 1,
		sent:     make(map[uint64][]byte),
		opened:   make(map[uint64][sha256.Size]byte),
		wire:     WireVersionV3,
		hybrid:   true,
	}, nil
}

func splitOfferV3(msg []byte) (eph, kemEK, mac []byte, err error) {
	if err := checkWire(msg); err != nil {
		return nil, nil, nil, err
	}
	if msg[1] != WireVersionV3 || msg[0] != typeOffer || len(msg) < 2+2+2+32+kemEKSize+32 {
		return nil, nil, nil, ErrRefused
	}
	idLen := int(binary.BigEndian.Uint16(msg[2:4]))
	if len(msg) < 4+idLen+2 {
		return nil, nil, nil, ErrRefused
	}
	keyLen := int(binary.BigEndian.Uint16(msg[4+idLen : 6+idLen]))
	rest := 6 + idLen + keyLen
	if len(msg) != rest+32+kemEKSize+32 {
		return nil, nil, nil, ErrRefused
	}
	eph = msg[rest : rest+32]
	kemEK = msg[rest+32 : rest+32+kemEKSize]
	mac = msg[rest+32+kemEKSize:]
	if _, err := mlkem.NewEncapsulationKey1024(kemEK); err != nil {
		return nil, nil, nil, ErrRefused
	}
	return eph, kemEK, mac, nil
}

func splitReplyV3(msg []byte) (eph, kemCT, mac []byte, err error) {
	if err := checkWire(msg); err != nil {
		return nil, nil, nil, err
	}
	if msg[1] != WireVersionV3 || len(msg) != 2+32+kemCTSize+32 || msg[0] != typeReply {
		return nil, nil, nil, ErrRefused
	}
	eph = msg[2:34]
	kemCT = msg[34 : 34+kemCTSize]
	mac = msg[34+kemCTSize:]
	if len(kemCT) != kemCTSize {
		return nil, nil, nil, ErrRefused
	}
	return eph, kemCT, mac, nil
}
