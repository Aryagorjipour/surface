package session

import "testing"

func BenchmarkWireV2Handshake(b *testing.B) {
	key, err := NewHandshakeKey()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		offer, st, err := OfferV2("bench-req", "caller", "target", "caller-id", "target-id", key)
		if err != nil {
			b.Fatal(err)
		}
		reply, _, err := AcceptOffer(offer, "bench-req", "caller", "target", "caller-id", "target-id", key, false)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := FinishOffer(reply, st); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWireV3Handshake(b *testing.B) {
	key, err := NewHandshakeKey()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		offer, st, err := Offer("bench-req", "caller", "target", "caller-id", "target-id", key)
		if err != nil {
			b.Fatal(err)
		}
		reply, _, err := AcceptOffer(offer, "bench-req", "caller", "target", "caller-id", "target-id", key, false)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := FinishOffer(reply, st); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWireHandshakeSizes(b *testing.B) {
	key, err := NewHandshakeKey()
	if err != nil {
		b.Fatal(err)
	}
	offerV2, _, err := OfferV2("01234567-89ab-cdef-0123-456789abcdef", "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", "target", "caller-id", "target-id", key)
	if err != nil {
		b.Fatal(err)
	}
	replyV2, _, err := AcceptOffer(offerV2, "01234567-89ab-cdef-0123-456789abcdef", "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", "target", "caller-id", "target-id", key, false)
	if err != nil {
		b.Fatal(err)
	}
	offerV3, _, err := Offer("01234567-89ab-cdef-0123-456789abcdef", "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", "target", "caller-id", "target-id", key)
	if err != nil {
		b.Fatal(err)
	}
	replyV3, _, err := AcceptOffer(offerV3, "01234567-89ab-cdef-0123-456789abcdef", "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", "target", "caller-id", "target-id", key, false)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = len(offerV2) + len(replyV2) + len(offerV3) + len(replyV3)
	}
	b.ReportMetric(float64(len(offerV2)), "v2-offer-B")
	b.ReportMetric(float64(len(replyV2)), "v2-reply-B")
	b.ReportMetric(float64(len(offerV3)), "v3-offer-B")
	b.ReportMetric(float64(len(replyV3)), "v3-reply-B")
}
