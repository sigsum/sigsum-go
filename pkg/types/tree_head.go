package types

import (
	"fmt"
	"io"

	"sigsum.org/sigsum-go/v2/pkg/ascii"
	"sigsum.org/sigsum-go/v2/pkg/checkpoint"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
	"sigsum.org/sigsum-go/v2/pkg/merkle"
)

const (
	CheckpointNamePrefix = "sigsum.org/v1/tree/"
)

type SignedTreeHead struct {
	merkle.TreeHead
	Signature crypto.Ed25519Signature
}

type CosignedTreeHead struct {
	SignedTreeHead
	Cosignatures map[crypto.Hash]checkpoint.Cosignature
}

func SigsumCheckpointOrigin(publicKey crypto.PublicKey) string {
	return fmt.Sprintf("%s%x", CheckpointNamePrefix, publicKey.Hash())
}

func SignTreeHead(signer crypto.Signer, th *merkle.TreeHead) (SignedTreeHead, error) {
	pub := signer.Public()
	sig, err := checkpoint.SignTreeHead(signer, SigsumCheckpointOrigin(pub), th)
	if err != nil {
		return SignedTreeHead{}, fmt.Errorf("failed signing tree head: %w", err)
	}

	return SignedTreeHead{
		TreeHead:  *th,
		Signature: sig,
	}, nil
}

func (sth *SignedTreeHead) ToASCII(w io.Writer) error {
	if err := ascii.WriteInt(w, "size", sth.Size); err != nil {
		return err
	}
	if err := ascii.WriteHash(w, "root_hash", &sth.RootHash); err != nil {
		return err
	}
	return ascii.WriteSignature(w, "signature", &sth.Signature)
}

// Doesn't require EOF, so it can be used for parsing a signed tree
// head embedded in a larger struct.
func (sth *SignedTreeHead) Parse(p *ascii.Parser) error {
	var err error
	sth.Size, err = p.GetInt("size")
	if err != nil {
		return err
	}
	sth.RootHash, err = p.GetHash("root_hash")
	if err != nil {
		return err
	}
	sth.Signature, err = p.GetSignature("signature")
	return err
}

func (sth *SignedTreeHead) FromASCII(r io.Reader) error {
	p := ascii.NewParser(r)
	err := sth.Parse(&p)
	if err != nil {
		return err
	}
	return p.GetEOF()
}

func (sth *SignedTreeHead) Verify(key *crypto.Ed25519PublicKey) bool {
	return checkpoint.VerifyTreeHead(key, SigsumCheckpointOrigin(key), &sth.TreeHead, sth.Signature[:])
}

func (cth *CosignedTreeHead) ToASCII(w io.Writer) error {
	if err := cth.SignedTreeHead.ToASCII(w); err != nil {
		return err
	}
	// Note that this produces the cosignature lines in a
	// non-deterministic order.
	for keyHash, cs := range cth.Cosignatures {
		if err := ascii.WriteLine(w, "cosignature", keyHash[:], cs.Timestamp, cs.Signature[:]); err != nil {
			return err
		}
	}
	return nil
}

func ParseCosignature(p *ascii.Parser) (crypto.Hash, checkpoint.Cosignature, error) {
	v, err := p.GetValues("cosignature", 3)
	if err != nil {
		return crypto.Hash{}, checkpoint.Cosignature{}, err
	}
	keyHash, err := crypto.HashFromHex(v[0])
	if err != nil {
		return crypto.Hash{}, checkpoint.Cosignature{}, err
	}
	timestamp, err := ascii.IntFromDecimal(v[1])
	if err != nil {
		return crypto.Hash{}, checkpoint.Cosignature{}, err
	}
	signature, err := crypto.Ed25519SignatureFromHex(v[2])
	if err != nil {
		return crypto.Hash{}, checkpoint.Cosignature{}, err
	}
	return keyHash, checkpoint.Cosignature{Timestamp: timestamp, Signature: signature}, nil
}

// Second return value is true if list was terminated by an empty
// line, false if terminated by EOF.
func ParseCosignatures(p *ascii.Parser) (map[crypto.Hash]checkpoint.Cosignature, bool, error) {
	cosignatures := make(map[crypto.Hash]checkpoint.Cosignature)
	for {
		keyHash, cs, err := ParseCosignature(p)
		if err != nil {
			if err == io.EOF {
				return cosignatures, false, nil
			}
			if err == ascii.ErrEmptyLine {
				return cosignatures, true, nil
			}
			return nil, false, err
		}
		if _, ok := cosignatures[keyHash]; ok {
			return nil, false, fmt.Errorf("duplicate cosignature keyhash")
		}
		cosignatures[keyHash] = cs
	}
}

// First return value is true if list was terminated by an empty
// line, false if terminated by EOF.
func (cth *CosignedTreeHead) Parse(p *ascii.Parser) (bool, error) {
	err := cth.SignedTreeHead.Parse(p)
	if err != nil {
		return false, err
	}
	var emptyLine bool
	cth.Cosignatures, emptyLine, err = ParseCosignatures(p)
	return emptyLine, err
}

func (cth *CosignedTreeHead) FromASCII(r io.Reader) error {
	p := ascii.NewParser(r)
	emptyLine, err := cth.Parse(&p)
	if err != nil {
		return err
	}
	if emptyLine {
		return ascii.ErrEmptyLine
	}
	return err
}
