package ssh

import (
	"crypto/rand"
	"fmt"
	"io"

	"sigsum.org/sigsum-go/v2/pkg/crypto"
)

const (
	Ed25519Name = "ssh-ed25519"
)

func Ed25519PublicKeyFromBlob(blob []byte) (crypto.Ed25519PublicKey, error) {
	if got, want := len(blob), crypto.Ed25519PublicKeySize; got != want {
		return crypto.Ed25519PublicKey{}, fmt.Errorf("unexpected size of ssh ed25519 public key: got %d, want %d", got, want)
	}
	return crypto.Ed25519PublicKey(blob), nil
}

func Ed25519SignerFromBlob(blob []byte) (*crypto.Ed25519Signer, error) {
	if got, want := len(blob), crypto.Ed25519PrivateKeySize; got != want {
		return nil, fmt.Errorf("unexpected size of ssh ed25519 private key: got %d, want %d", got, want)
	}
	priv := crypto.Ed25519PrivateKey(blob)
	return crypto.NewEd25519Signer(&priv), nil
}

func FormatEd25519PublicKey(pub *crypto.Ed25519PublicKey) string {
	return formatPublicKey(Ed25519Name, pub[:])
}

func writeEd25519PrivateKeyFile(w io.Writer, pub *crypto.Ed25519PublicKey, priv *crypto.Ed25519PrivateKey, nonce [4]byte) error {
	return writePrivateKeyFile(w, Ed25519Name, pub[:], priv[:], nonce)
}

func WriteEd25519PrivateKeyFile(w io.Writer, pub *crypto.Ed25519PublicKey, priv *crypto.Ed25519PrivateKey) error {
	var nonce [4]byte
	_, err := rand.Read(nonce[:])
	if err != nil {
		return err
	}
	return writeEd25519PrivateKeyFile(w, pub, priv, nonce)
}
