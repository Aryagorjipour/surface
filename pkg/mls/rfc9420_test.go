package mls

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/secrettree"
	"github.com/thomas-vilte/mls-go/treesync"
)

const rfcCS1 = ciphersuite.MLS128DHKEMX25519

func TestRFC9420CryptoBasicsCS1(t *testing.T) {
	var vectors []cryptoBasicsVector
	readJSON(t, "crypto-basics.json", &vectors)
	found := false
	for _, v := range vectors {
		if ciphersuite.CipherSuite(v.CipherSuite) != rfcCS1 {
			continue
		}
		found = true
		secret := ciphersuite.NewSecretForCS(rfcCS1, mustHex(t, v.DeriveSecret.Secret))
		out, err := secret.DeriveSecret(rfcCS1, v.DeriveSecret.Label)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out.AsSlice(), mustHex(t, v.DeriveSecret.Out)) {
			t.Fatal("derive_secret")
		}
		secret = ciphersuite.NewSecretForCS(rfcCS1, mustHex(t, v.ExpandWithLabel.Secret))
		expanded, err := secret.KdfExpandLabel(v.ExpandWithLabel.Label, mustHex(t, v.ExpandWithLabel.Context), v.ExpandWithLabel.Length)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(expanded.AsSlice(), mustHex(t, v.ExpandWithLabel.Out)) {
			t.Fatal("expand_with_label")
		}
		pub := ciphersuite.NewMLSSignaturePublicKey(mustHex(t, v.SignWithLabel.Pub), ciphersuite.ED25519)
		if err := ciphersuite.VerifyWithLabel(pub, v.SignWithLabel.Label, mustHex(t, v.SignWithLabel.Content), ciphersuite.NewSignature(mustHex(t, v.SignWithLabel.Signature))); err != nil {
			t.Fatalf("sign_with_label: %v", err)
		}
		ct, err := ciphersuite.EncryptWithLabel(mustHex(t, v.EncryptWithLabel.Pub), v.EncryptWithLabel.Label, mustHex(t, v.EncryptWithLabel.Context), mustHex(t, v.EncryptWithLabel.Plaintext), rfcCS1)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := ciphersuite.DecryptWithLabel(mustHex(t, v.EncryptWithLabel.Priv), v.EncryptWithLabel.Label, mustHex(t, v.EncryptWithLabel.Context), ct, rfcCS1)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(plain, mustHex(t, v.EncryptWithLabel.Plaintext)) {
			t.Fatal("encrypt_with_label")
		}
	}
	if !found {
		t.Fatal("missing CS1 crypto-basics vector")
	}
}

func TestRFC9420KeyScheduleCS1(t *testing.T) {
	var vectors []keyScheduleVector
	readJSON(t, "key-schedule.json", &vectors)
	found := false
	for _, vec := range vectors {
		if ciphersuite.CipherSuite(vec.CipherSuite) != rfcCS1 {
			continue
		}
		found = true
		initSecret := ciphersuite.NewSecretForCS(rfcCS1, mustHex(t, vec.InitialInitSecret))
		for i, epoch := range vec.Epochs {
			ks := schedule.NewKeySchedule(rfcCS1, initSecret)
			ks.SetCommitSecret(ciphersuite.NewSecretForCS(rfcCS1, mustHex(t, epoch.CommitSecret)))
			joiner, err := ks.ComputeJoinerSecret(mustHex(t, epoch.GroupContext))
			if err != nil {
				t.Fatalf("epoch %d joiner: %v", i, err)
			}
			if !bytes.Equal(joiner.AsSlice(), mustHex(t, epoch.JoinerSecret)) {
				t.Fatalf("epoch %d joiner_secret", i)
			}
			if err := ks.SetPskSecretDirect(ciphersuite.NewSecretForCS(rfcCS1, mustHex(t, epoch.PskSecret))); err != nil {
				t.Fatal(err)
			}
			welcome, err := ks.ComputeWelcomeSecret()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(welcome.AsSlice(), mustHex(t, epoch.WelcomeSecret)) {
				t.Fatalf("epoch %d welcome_secret", i)
			}
			if _, err := ks.ComputeEpochSecret(mustHex(t, epoch.GroupContext)); err != nil {
				t.Fatal(err)
			}
			secrets, err := ks.DeriveEpochSecrets()
			if err != nil {
				t.Fatal(err)
			}
			checkSecret(t, i, "sender_data_secret", secrets.SenderDataSecret, epoch.SenderDataSecret)
			checkSecret(t, i, "encryption_secret", secrets.EncryptionSecret, epoch.EncryptionSecret)
			checkSecret(t, i, "exporter_secret", secrets.ExporterSecret, epoch.ExporterSecret)
			checkSecret(t, i, "epoch_authenticator", secrets.AuthenticationSecret, epoch.EpochAuthenticator)
			checkSecret(t, i, "confirmation_key", secrets.ConfirmationKey, epoch.ConfirmationKey)
			checkSecret(t, i, "membership_key", secrets.MembershipKey, epoch.MembershipKey)
			checkSecret(t, i, "init_secret", secrets.InitSecret, epoch.InitSecret)
			if epoch.Exporter != nil {
				got, err := schedule.Exporter(secrets.ExporterSecret, rfcCS1, schedule.ExporterLabel(epoch.Exporter.Label), mustHex(t, epoch.Exporter.Context), epoch.Exporter.Length)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, mustHex(t, epoch.Exporter.Secret)) {
					t.Fatalf("epoch %d exporter", i)
				}
			}
			initSecret = secrets.InitSecret.Clone()
		}
	}
	if !found {
		t.Fatal("missing CS1 key-schedule vector")
	}
}

func TestRFC9420SecretTreeCS1(t *testing.T) {
	var vectors []secretTreeVector
	readJSON(t, "secret-tree.json", &vectors)
	found := 0
	for _, v := range vectors {
		if ciphersuite.CipherSuite(v.CipherSuite) != rfcCS1 {
			continue
		}
		found++
		enc := mustHex(t, v.EncryptionSecret)
		for leafIndex, gens := range v.Leaves {
			tree, err := secrettree.NewTree(ciphersuite.NewSecretForCS(rfcCS1, enc), uint32(len(v.Leaves)), rfcCS1)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := tree.LeafForIndex(uint32(leafIndex))
			if err != nil {
				t.Fatal(err)
			}
			for _, gen := range gens {
				appKey, err := leaf.ApplicationKey(gen.Generation)
				if err != nil {
					t.Fatal(err)
				}
				appNonce, err := leaf.ApplicationNonce(gen.Generation)
				if err != nil {
					t.Fatal(err)
				}
				hsKey, err := leaf.HandshakeKey(gen.Generation)
				if err != nil {
					t.Fatal(err)
				}
				hsNonce, err := leaf.HandshakeNonce(gen.Generation)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(appKey, mustHex(t, gen.ApplicationKey)) || !bytes.Equal(appNonce, mustHex(t, gen.ApplicationNonce)) {
					t.Fatalf("leaf %d gen %d application", leafIndex, gen.Generation)
				}
				if !bytes.Equal(hsKey, mustHex(t, gen.HandshakeKey)) || !bytes.Equal(hsNonce, mustHex(t, gen.HandshakeNonce)) {
					t.Fatalf("leaf %d gen %d handshake", leafIndex, gen.Generation)
				}
			}
		}
	}
	if found == 0 {
		t.Fatal("missing CS1 secret-tree vectors")
	}
}

func TestRFC9420TreeMath(t *testing.T) {
	var vectors []treeMathVector
	readJSON(t, "tree-math.json", &vectors)
	if len(vectors) == 0 {
		t.Fatal("empty tree-math vectors")
	}
	for _, v := range vectors {
		tree := treesync.NewRatchetTree(v.NLeaves)
		if uint32(tree.Root()) != v.Root {
			t.Fatalf("root got %d want %d", tree.Root(), v.Root)
		}
		for i := uint32(0); i < v.NNodes; i++ {
			idx := treesync.NodeIndex(i)
			if i < uint32(len(v.Parent)) {
				parent, err := tree.Parent(idx)
				if v.Parent[i] == nil {
					if err == nil {
						t.Fatalf("node %d parent", i)
					}
				} else if err != nil || uint32(parent) != *v.Parent[i] {
					t.Fatalf("node %d parent", i)
				}
			}
		}
	}
}

func TestRFC9420WelcomeCS1(t *testing.T) {
	var vectors []welcomeVector
	readJSON(t, "welcome.json", &vectors)
	found := false
	for _, v := range vectors {
		if ciphersuite.CipherSuite(v.CipherSuite) != rfcCS1 {
			continue
		}
		found = true
		kpData := mustHex(t, v.KeyPackage)
		if len(kpData) < 4 {
			t.Fatal("short key package")
		}
		if _, err := keypackages.UnmarshalKeyPackage(kpData[4:]); err != nil {
			t.Fatal(err)
		}
		welcomeData := mustHex(t, v.Welcome)
		if len(welcomeData) < 4 {
			t.Fatal("short welcome")
		}
		welcome, err := group.UnmarshalWelcome(welcomeData[4:])
		if err != nil {
			t.Fatal(err)
		}
		if welcome.CipherSuite != rfcCS1 {
			t.Fatalf("welcome suite %d", welcome.CipherSuite)
		}
	}
	if !found {
		t.Fatal("missing CS1 welcome vector")
	}
}

func TestRFC9420TranscriptHashesCS1(t *testing.T) {
	var vectors []transcriptVector
	readJSON(t, "transcript-hashes.json", &vectors)
	found := false
	for _, v := range vectors {
		if ciphersuite.CipherSuite(v.CipherSuite) != rfcCS1 {
			continue
		}
		found = true
		ac, err := framing.UnmarshalAuthenticatedContent(mustHex(t, v.AuthenticatedContent))
		if err != nil {
			t.Fatal(err)
		}
		input, err := framing.NewConfirmedTranscriptHashInput(ac)
		if err != nil {
			t.Fatal(err)
		}
		confirmed, err := input.Compute(rfcCS1, mustHex(t, v.InterimTranscriptHashBefore))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(confirmed, mustHex(t, v.ConfirmedTranscriptHashAfter)) {
			t.Fatal("confirmed_transcript_hash_after")
		}
		tag := schedule.ComputeConfirmationTag(rfcCS1, mustHex(t, v.ConfirmationKey), confirmed)
		interim := schedule.ComputeInterimTranscriptHash(rfcCS1, confirmed, tag)
		if !bytes.Equal(interim, mustHex(t, v.InterimTranscriptHashAfter)) {
			t.Fatal("interim_transcript_hash_after")
		}
	}
	if !found {
		t.Fatal("missing CS1 transcript-hashes vector")
	}
}

func TestRFC9420MessageProtectionParseCS1(t *testing.T) {
	var vectors []messageProtectionVector
	readJSON(t, "message-protection.json", &vectors)
	found := false
	for _, v := range vectors {
		if ciphersuite.CipherSuite(v.CipherSuite) != rfcCS1 {
			continue
		}
		found = true
		for _, field := range []string{v.ProposalPub, v.CommitPub, v.ApplicationPriv, v.ProposalPriv, v.CommitPriv} {
			if _, err := framing.UnmarshalMLSMessage(mustHex(t, field)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !found {
		t.Fatal("missing CS1 message-protection vector")
	}
}

type cryptoBasicsVector struct {
	CipherSuite  uint16 `json:"cipher_suite"`
	DeriveSecret struct {
		Secret string `json:"secret"`
		Label  string `json:"label"`
		Out    string `json:"out"`
	} `json:"derive_secret"`
	ExpandWithLabel struct {
		Secret  string `json:"secret"`
		Label   string `json:"label"`
		Context string `json:"context"`
		Length  int    `json:"length"`
		Out     string `json:"out"`
	} `json:"expand_with_label"`
	SignWithLabel struct {
		Pub       string `json:"pub"`
		Label     string `json:"label"`
		Content   string `json:"content"`
		Signature string `json:"signature"`
	} `json:"sign_with_label"`
	EncryptWithLabel struct {
		Priv      string `json:"priv"`
		Pub       string `json:"pub"`
		Label     string `json:"label"`
		Context   string `json:"context"`
		Plaintext string `json:"plaintext"`
	} `json:"encrypt_with_label"`
}

type keyScheduleEpoch struct {
	CommitSecret       string `json:"commit_secret"`
	JoinerSecret       string `json:"joiner_secret"`
	PskSecret          string `json:"psk_secret"`
	GroupContext       string `json:"group_context"`
	WelcomeSecret      string `json:"welcome_secret"`
	EncryptionSecret   string `json:"encryption_secret"`
	SenderDataSecret   string `json:"sender_data_secret"`
	ExporterSecret     string `json:"exporter_secret"`
	EpochAuthenticator string `json:"epoch_authenticator"`
	ConfirmationKey    string `json:"confirmation_key"`
	MembershipKey      string `json:"membership_key"`
	InitSecret         string `json:"init_secret"`
	Exporter           *struct {
		Context string `json:"context"`
		Label   string `json:"label"`
		Length  int    `json:"length"`
		Secret  string `json:"secret"`
	} `json:"exporter,omitempty"`
}

type keyScheduleVector struct {
	CipherSuite       uint16             `json:"cipher_suite"`
	InitialInitSecret string             `json:"initial_init_secret"`
	Epochs            []keyScheduleEpoch `json:"epochs"`
}

type secretTreeLeafGeneration struct {
	Generation       uint32 `json:"generation"`
	ApplicationKey   string `json:"application_key"`
	ApplicationNonce string `json:"application_nonce"`
	HandshakeKey     string `json:"handshake_key"`
	HandshakeNonce   string `json:"handshake_nonce"`
}

type secretTreeVector struct {
	CipherSuite      uint16                       `json:"cipher_suite"`
	EncryptionSecret string                       `json:"encryption_secret"`
	Leaves           [][]secretTreeLeafGeneration `json:"leaves"`
}

type treeMathVector struct {
	NLeaves uint32    `json:"n_leaves"`
	NNodes  uint32    `json:"n_nodes"`
	Root    uint32    `json:"root"`
	Parent  []*uint32 `json:"parent"`
}

type welcomeVector struct {
	CipherSuite uint16 `json:"cipher_suite"`
	KeyPackage  string `json:"key_package"`
	Welcome     string `json:"welcome"`
}

type transcriptVector struct {
	CipherSuite                  uint16 `json:"cipher_suite"`
	ConfirmationKey              string `json:"confirmation_key"`
	AuthenticatedContent         string `json:"authenticated_content"`
	InterimTranscriptHashBefore  string `json:"interim_transcript_hash_before"`
	ConfirmedTranscriptHashAfter string `json:"confirmed_transcript_hash_after"`
	InterimTranscriptHashAfter   string `json:"interim_transcript_hash_after"`
}

type messageProtectionVector struct {
	CipherSuite     uint16 `json:"cipher_suite"`
	ProposalPub     string `json:"proposal_pub"`
	CommitPub       string `json:"commit_pub"`
	ApplicationPriv string `json:"application_priv"`
	ProposalPriv    string `json:"proposal_priv"`
	CommitPriv      string `json:"commit_priv"`
}

func readJSON(t *testing.T, name string, dest any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "rfc9420", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, dest); err != nil {
		t.Fatal(err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func checkSecret(t *testing.T, epoch int, name string, got *ciphersuite.Secret, wantHex string) {
	t.Helper()
	if got == nil || !bytes.Equal(got.AsSlice(), mustHex(t, wantHex)) {
		t.Fatalf("epoch %d %s", epoch, name)
	}
}
