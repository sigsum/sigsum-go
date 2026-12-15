package ssh

import (
	"bytes"
	"encoding/hex"
	"testing"

	"sigsum.org/sigsum-go/v2/pkg/crypto"
)

func TestParsePrivateKeyFile(t *testing.T) {
	// Generated with ssh-keygen -q -N '' -t ed25519 -f test.key
	testPriv := []byte(
		`-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCA7NJS5FcoZ5MTq9ad2sujyYF+KwjHjZRV6Q8maqHQeAAAAJjnOhbl5zoW
5QAAAAtzc2gtZWQyNTUxOQAAACCA7NJS5FcoZ5MTq9ad2sujyYF+KwjHjZRV6Q8maqHQeA
AAAEAwD0Vne2KfZCN+zKUSrRai+/6Vz5ivCQrvT1wU47e1SoDs0lLkVyhnkxOr1p3ay6PJ
gX4rCMeNlFXpDyZqodB4AAAADm5pc3NlQGJseWdsYW5zAQIDBAUGBw==
-----END OPENSSH PRIVATE KEY-----
`)
	testPub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIDs0lLkVyhnkxOr1p3ay6PJgX4rCMeNlFXpDyZqodB4"
	name, pub, priv, err := ParsePrivateKeyFile(testPriv)
	if err != nil {
		t.Fatalf("parsing failed: %v", err)
	}
	if want := Ed25519Name; name != want {
		t.Errorf("unexpected private key type: %q, expected %q", name, want)
	}
	if want :=
		mustDecodeHex(t, "300f45677b629f64237ecca512ad16a2fbfe95cf98af090aef4f5c14e3b7b54a"); !bytes.Equal(priv, want[:]) {
		t.Errorf("unexpected private key: %x, expected %x", priv, want)
	}
	pubName, pubFromFile, _, err := ParsePublicKey(testPub)
	if err != nil {
		t.Fatalf("failed to parse pubkey file")
	}
	if want := Ed25519Name; pubName != want {
		t.Errorf("unexpected public key type: %q, expected %q", pubName, want)
	}
	if !bytes.Equal(pub, pubFromFile[:]) {
		t.Errorf("inconsistent public key, doesn't match pubkey file")
	}
}

func mustDecodeHex(t *testing.T, s string) crypto.Ed25519PrivateKey {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(b), crypto.Ed25519PrivateKeySize; got != want {
		t.Fatalf("unexpected length of hex data, got %d, want %d", got, want)
	}
	return crypto.Ed25519PrivateKey(b)
}
