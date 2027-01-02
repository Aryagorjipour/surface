package session

import "testing"

func FuzzV3OfferParser(f *testing.F) {
	key, err := NewHandshakeKey()
	if err != nil {
		f.Fatal(err)
	}
	offer, _, err := Offer("fuzz-req", "caller", "target", "caller-id", "target-id", key)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(offer)
	f.Add(offer[:len(offer)/2])
	f.Add(append(append([]byte(nil), offer...), 0x00))
	wrong := append([]byte(nil), offer...)
	wrong[1] = WireVersion
	f.Add(wrong)
	f.Add([]byte{typeOffer, WireVersionV3})
	f.Fuzz(func(t *testing.T, msg []byte) {
		_, _, _, _ = splitOfferV3(msg)
		_, _, _ = OfferNames(msg)
	})
}

func FuzzV3ReplyParser(f *testing.F) {
	key, err := NewHandshakeKey()
	if err != nil {
		f.Fatal(err)
	}
	offer, _, err := Offer("fuzz-req", "caller", "target", "caller-id", "target-id", key)
	if err != nil {
		f.Fatal(err)
	}
	reply, _, err := AcceptOffer(offer, "fuzz-req", "caller", "target", "caller-id", "target-id", key, false)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(reply)
	f.Add(reply[:len(reply)/2])
	f.Add(append(append([]byte(nil), reply...), 0x00))
	wrong := append([]byte(nil), reply...)
	wrong[1] = WireVersion
	f.Add(wrong)
	f.Add([]byte{typeReply, WireVersionV3})
	f.Fuzz(func(t *testing.T, msg []byte) {
		_, _, _, _ = splitReplyV3(msg)
	})
}
