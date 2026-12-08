package ssh

import (
	"crypto/rand"
	"fmt"
	"io"

	"sigsum.org/sigsum-go/v2/pkg/crypto"
)

const (
	// See https://www.iana.org/assignments/ssh-parameters
	MLDSA44Name = "ssh-mldsa-44"
)

func MLDSA44PublicKeyFromBlob(blob []byte) (*crypto.MLDSA44PublicKey, error) {
	if got, want := len(blob), crypto.MLDSA44PublicKeySize; got != want {
		return nil, fmt.Errorf("unexpected size of ssh mldsa44 public key: got %d, want %d", got, want)
	}
	pub := crypto.MLDSA44PublicKey(blob)
	return &pub, nil
}

func MLDSA44SignerFromBlob(blob []byte) (*crypto.MLDSA44Signer, error) {
	if got, want := len(blob), crypto.MLDSA44PrivateKeySize; got != want {
		return nil, fmt.Errorf("unexpected size of ssh mldsa44 private key: got %d, want %d", got, want)
	}
	priv := crypto.MLDSA44PrivateKey(blob)
	return crypto.NewMLDSA44Signer(&priv), nil
}

func FormatMLDSA44PublicKey(pub *crypto.MLDSA44PublicKey) string {
	return formatPublicKey(MLDSA44Name, pub[:])
}

func writeMLDSA44PrivateKeyFile(w io.Writer, pub *crypto.MLDSA44PublicKey, priv *crypto.MLDSA44PrivateKey, nonce [4]byte) error {
	return writePrivateKeyFile(w, MLDSA44Name, pub[:], priv[:], nonce)
}

func WriteMLDSA44PrivateKeyFile(w io.Writer, pub *crypto.MLDSA44PublicKey, priv *crypto.MLDSA44PrivateKey) error {
	var nonce [4]byte
	_, err := rand.Read(nonce[:])
	if err != nil {
		return err
	}
	return writeMLDSA44PrivateKeyFile(w, pub, priv, nonce)
}
