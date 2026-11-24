package types

import (
	"errors"
	"fmt"
	"io"

	"sigsum.org/sigsum-go/v2/pkg/ascii"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
	"sigsum.org/sigsum-go/v2/pkg/merkle"
)

const (
	TreeLeafNamespace = "sigsum.org/v1/tree-leaf"
)

var ErrUnknownKeyHash = errors.New("leaf key hash not known")

type Leaf struct {
	Checksum  crypto.Hash
	Signature crypto.Ed25519Signature
	KeyHash   crypto.Hash
}

func leafSignedData(checksum *crypto.Hash) []byte {
	return crypto.AttachNamespace(TreeLeafNamespace, checksum[:])
}

func SignLeafChecksum(signer crypto.Signer, checksum *crypto.Hash) (crypto.Ed25519Signature, error) {
	return signEd25519(signer, leafSignedData(checksum))
}

func VerifyLeafChecksum(key *crypto.Ed25519PublicKey, checksum *crypto.Hash, sig crypto.Signature) bool {
	return key.Verify(leafSignedData(checksum), sig)
}

func SignLeafMessage(signer crypto.Signer, msg []byte) (crypto.Ed25519Signature, error) {
	checksum := crypto.HashBytes(msg)
	return SignLeafChecksum(signer, &checksum)
}

func VerifyLeafMessage(key *crypto.Ed25519PublicKey, msg []byte, sig crypto.Signature) bool {
	checksum := crypto.HashBytes(msg)
	return VerifyLeafChecksum(key, &checksum, sig)
}

func (l *Leaf) Verify(keys map[crypto.Hash]crypto.Ed25519PublicKey) error {
	key, ok := keys[l.KeyHash]
	if !ok {
		return ErrUnknownKeyHash
	}
	if !VerifyLeafChecksum(&key, &l.Checksum, l.Signature[:]) {
		return fmt.Errorf("invalid leaf signature")
	}
	return nil
}

func (l *Leaf) ToBinary() []byte {
	b := make([]byte, 128)
	copy(b[:32], l.Checksum[:])
	copy(b[32:96], l.Signature[:])
	copy(b[96:], l.KeyHash[:])
	return b
}

func (l *Leaf) ToHash() crypto.Hash {
	return merkle.HashLeafNode(l.ToBinary())
}

func (l *Leaf) FromBinary(b []byte) error {
	if len(b) != 128 {
		return fmt.Errorf("types: invalid leaf size: %d", len(b))
	}

	l.Checksum = crypto.Hash(b[:32])
	l.Signature = crypto.Ed25519Signature(b[32:96])
	l.KeyHash = crypto.Hash(b[96:])
	return nil
}

func (l *Leaf) ToASCII(w io.Writer) error {
	return ascii.WriteLine(w, "leaf",
		l.Checksum[:], l.Signature[:], l.KeyHash[:])
}

func LeavesToASCII(w io.Writer, leaves []Leaf) error {
	for _, leaf := range leaves {
		if err := leaf.ToASCII(w); err != nil {
			return err
		}
	}
	return nil
}

func (l *Leaf) Parse(p *ascii.Parser) error {
	v, err := p.GetValues("leaf", 3)
	if err != nil {
		return err
	}
	l.Checksum, err = crypto.HashFromHex(v[0])
	if err != nil {
		return fmt.Errorf("invalid leaf checksum: %v", err)
	}
	l.Signature, err = crypto.Ed25519SignatureFromHex(v[1])
	if err != nil {
		return fmt.Errorf("invalid leaf signature: %v", err)
	}
	l.KeyHash, err = crypto.HashFromHex(v[2])
	if err != nil {
		return fmt.Errorf("invalid leaf key hash: %v", err)
	}
	return nil
}

func LeavesFromASCII(r io.Reader, maxCount uint64) ([]Leaf, error) {
	var leaves []Leaf
	p := ascii.NewParser(r)
	for {
		var leaf Leaf
		err := leaf.Parse(&p)
		if err == io.EOF {
			if len(leaves) == 0 {
				return nil, fmt.Errorf("no leaves")
			}
			return leaves, nil
		}
		if err != nil {
			return nil, err
		}
		if uint64(len(leaves)) >= maxCount {
			return nil, fmt.Errorf("too many leaves, expected at most %d", maxCount)
		}
		leaves = append(leaves, leaf)
	}
}

func signEd25519(signer crypto.Signer, msg []byte) (crypto.Ed25519Signature, error) {
	sig, err := signer.Sign(msg)
	if err != nil {
		return crypto.Ed25519Signature{}, err
	}
	if len(sig) != crypto.Ed25519SignatureSize {
		return crypto.Ed25519Signature{}, fmt.Errorf("unexpected signature size %d: ", len(sig))
	}
	return crypto.Ed25519Signature(sig), nil
}
