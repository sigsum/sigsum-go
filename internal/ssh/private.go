package ssh

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
)

// For documentation of the openssh private key format, see
// https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key
// https://coolaj86.com/articles/the-openssh-private-key-format
//
// This implementation supports only unencrypted ed25519 keys.

const (
	pemPrivateKeyTag = "OPENSSH PRIVATE KEY"
)

var (
	ErrNotPEM = errors.New("not a PEM file")

	opensshPrivateKeyPrefix = bytes.Join([][]byte{
		[]byte("openssh-key-v1"), {0},
		// cipher "none", kdf "none"
		serializeString("none"), serializeString("none"),
		serializeUint32(0), serializeUint32(1), // empty kdf, and #keys = 1
	}, nil)
	opensshPrivateKeyPadding = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
)

// Deterministic variant with nonce input, for unit testing.
func writePrivateKeyFile(w io.Writer, name string, pub, priv []byte, nonce [4]byte) error {
	pubBlob := serializePair(name, pub)
	inner := bytes.Join([][]byte{
		// Add nonce twice, presumably to check for correct decryption
		nonce[:], nonce[:],

		// Private key is public key + additional private parameters.
		pubBlob,

		// Finally, the ssh secret key, which includes the raw public
		// key once more.
		serializeString(bytes.Join([][]byte{priv, pub}, nil)),
		// Empty comment.
		serializeUint32(0),
	}, nil)

	blob := bytes.Join([][]byte{
		// Prefix + first copy of public key
		opensshPrivateKeyPrefix, serializeString(pubBlob),
		serializeString(padBlob(inner, 8)),
	}, nil)

	return pem.Encode(w, &pem.Block{Type: pemPrivateKeyTag, Bytes: blob})
}

// Returns algorithm name and raw blobs for public key and private key.
func ParsePrivateKeyFile(ascii []byte) (string, []byte, []byte, error) {
	data, err := parsePrivateKeyFile(ascii)
	if err != nil {
		return "", nil, nil, err
	}

	keys, err := parseBytes(data.privateKeyBlob, opensshPrivateKeyPadding, func(r io.Reader) (*keyPair, error) {
		return readPrivateKeyInner(r, data.publicKeyBlob)
	})
	if err != nil {
		return "", nil, nil, err
	}
	return keys.name, keys.pub, keys.priv, nil
}

func padBlob(blob []byte, blockSize int) []byte {
	if blockSize < 2 {
		return nil
	}
	padLen := blockSize - 1 - ((len(blob) + blockSize - 1) % blockSize)
	return append(blob, opensshPrivateKeyPadding[:padLen]...)
}

type privateKeyData struct {
	publicKeyBlob  []byte
	privateKeyBlob []byte
}

func parsePrivateKeyFile(ascii []byte) (*privateKeyData, error) {
	block, _ := pem.Decode(ascii)
	if block == nil {
		return nil, ErrNotPEM
	}
	if block.Type != pemPrivateKeyTag {
		return nil, fmt.Errorf("unexpected PEM tag: %q", block.Type)
	}
	return parseBytes(block.Bytes, nil, func(r io.Reader) (*privateKeyData, error) {
		if err := readSkip(r, opensshPrivateKeyPrefix); err != nil {
			return nil, err
		}
		publicKeyBlob, err := readString(r)
		if err != nil {
			return nil, fmt.Errorf("reading pubkey: %w", err)
		}
		privBlob, err := readString(r)
		if err != nil {
			return nil, fmt.Errorf("invalid private key: %v", err)
		}
		return &privateKeyData{
			publicKeyBlob:  publicKeyBlob,
			privateKeyBlob: privBlob,
		}, nil
	})
}

type keyPair struct {
	name string
	pub  []byte
	priv []byte
}

// readPrivateKeyInner reads the inner private key data, i.e. the
// section that is potentially encrypted.
func readPrivateKeyInner(r io.Reader, publicKeyBlob []byte) (*keyPair, error) {
	pair, err := parseBytes(publicKeyBlob, nil, func(r io.Reader) (*keyPair, error) {
		name, pub, err := readPublicKey(r)
		if err != nil {
			return nil, err
		}
		return &keyPair{name: name, pub: pub}, nil
	})
	if err != nil {
		return nil, err
	}
	n1, err := readUint32(r)
	if err != nil {
		return nil, err
	}
	n2, err := readUint32(r)
	if err != nil {
		return nil, err
	}

	if n1 != n2 {
		return nil, fmt.Errorf("wrong passphrase or invalid private key")
	}

	if err := readSkip(r, publicKeyBlob); err != nil {
		return nil, fmt.Errorf("invalid private key, inconsistent public key: %v", err)
	}
	// The keys blob consists of the private key + public key.
	keys, err := readString(r)
	if err != nil {
		return nil, fmt.Errorf("invalid private key, private key missing: %v", err)
	}
	var ok bool
	pair.priv, ok = bytes.CutSuffix(keys, pair.pub)
	if !ok {
		return nil, fmt.Errorf("inconsistent public key")
	}
	_, err = readString(r)
	if err != nil {
		return nil, fmt.Errorf("comment string missing")
	}
	return pair, nil
}
