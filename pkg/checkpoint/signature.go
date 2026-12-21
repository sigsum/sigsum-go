package checkpoint

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"sigsum.org/sigsum-go/v2/pkg/crypto"
)

// See https://github.com/C2SP/C2SP/blob/signed-note/v1.0.0-rc.1/signed-note.md
type SignatureType byte

const (
	SigTypeEd25519     SignatureType = 0x01
	SigTypeCosignature SignatureType = 0x04
)

type KeyId [4]byte

func NewKeyId(keyName string, sigType SignatureType, publicKey *crypto.Ed25519PublicKey) KeyId {
	hash := crypto.HashBytes(bytes.Join([][]byte{[]byte(keyName), []byte{0xA, byte(sigType)}, publicKey[:]}, nil))
	return KeyId(hash[:4])
}

func NewLogKeyId(keyName string, publicKey *crypto.Ed25519PublicKey) KeyId {
	return NewKeyId(keyName, SigTypeEd25519, publicKey)
}

func NewWitnessKeyId(keyName string, publicKey *crypto.Ed25519PublicKey) KeyId {
	return NewKeyId(keyName, SigTypeCosignature, publicKey)
}

func writeNoteSignature(w io.Writer, keyName string, keyId KeyId, signature []byte) error {
	_, err := fmt.Fprintf(w, "\u2014 %s %s\n", keyName,
		base64.StdEncoding.EncodeToString(bytes.Join([][]byte{keyId[:], signature[:]}, nil)))
	return err
}

// Input is a single signature line, with no trailing newline
// character. Returns key name, key id and base64-decoded signature blob.
func parseNoteSignature(line string) (string, KeyId, []byte, error) {
	fields := strings.Split(line, " ")
	if len(fields) != 3 || fields[0] != "\u2014" {
		return "", KeyId{}, nil, fmt.Errorf("invalid signature line %q", line)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[2])
	if err != nil {
		return "", KeyId{}, nil, err
	}
	if len(blob) <= 4 {
		return "", KeyId{}, nil, fmt.Errorf("invalid signature line %q", line)
	}
	return fields[1], KeyId(blob[:4]), blob[4:], nil
}

func WriteEd25519Signature(w io.Writer, origin string, keyId KeyId, signature *crypto.Ed25519Signature) error {
	return writeNoteSignature(w, origin, keyId, signature[:])
}
