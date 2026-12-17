package ssh

import (
	"bytes"
	"testing"

	"sigsum.org/sigsum-go/v2/pkg/crypto"
)

func TestFormatEd25519PublicKey(t *testing.T) {
	pub := crypto.Ed25519PublicKey{0, 1, 2, 3, 4}
	exp := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA sigsum key\n"
	pubFile := FormatEd25519PublicKey(&pub)
	if pubFile != exp {
		t.Errorf("unexpected pubkey file %q", pubFile)
	}
	name, blob, _, err := ParsePublicKey(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	if name != Ed25519Name {
		t.Errorf("unexpected key type %q", name)
	}
	if !bytes.Equal(pub[:], blob) {
		t.Errorf("unexpected pubkey blob %x", blob)
	}
}

func TestWriteEd25519PrivateKeyFile(t *testing.T) {
	expFile := []byte(
		`-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz
c2gtZWQyNTUxOQAAACDGPZYiP3oZYapEsY1zR4NQFx99FB/NNkkAY+1dWkur1gAA
AIgwMTIzMDEyMwAAAAtzc2gtZWQyNTUxOQAAACDGPZYiP3oZYapEsY1zR4NQFx99
FB/NNkkAY+1dWkur1gAAAEDerb7vAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AMY9liI/ehlhqkSxjXNHg1AXH30UH802SQBj7V1aS6vWAAAAAAECAwQF
-----END OPENSSH PRIVATE KEY-----
`)
	nonce := [4]byte{'0', '1', '2', '3'}
	priv := crypto.Ed25519PrivateKey{0xde, 0xad, 0xbe, 0xef}
	signer := crypto.NewEd25519Signer(&priv)
	pub := signer.Ed25519Public()

	var buf bytes.Buffer

	if err := writeEd25519PrivateKeyFile(&buf, &pub, &priv, nonce); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), expFile) {
		t.Errorf("unexpected file:\n%s", buf.Bytes())
	}
	name, pubBlob, privBlob, err := ParsePrivateKeyFile(buf.Bytes())
	if err != nil {
		t.Fatalf("failed to parse private key file: %v", err)
	}
	if want := Ed25519Name; name != want {
		t.Errorf("unexpected key type %q, wanted %q", name, want)
	}
	if !bytes.Equal(privBlob, priv[:]) {
		t.Errorf("unexpected private blob %x, wanted %x", privBlob, priv)
	}
	if !bytes.Equal(pubBlob, pub[:]) {
		t.Errorf("unexpected public blob %x, wanted %x", pubBlob, pub)
	}
}
