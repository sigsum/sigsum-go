package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"fmt"
)

// Implements a hybrid MLDSA44-Ed25519 signature, as specified in
// https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-sigs-19
// https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs-01
const (
	MLDSA44Ed25519SignatureSize  = MLDSA44SignatureSize + Ed25519SignatureSize
	MLDSA44Ed25519PublicKeySize  = MLDSA44PublicKeySize + Ed25519PublicKeySize
	MLDSA44Ed25519PrivateKeySize = MLDSA44PrivateKeySize + Ed25519PrivateKeySize

	mldsa44Ed25519Label = "COMPSIG-MLDSA44-Ed25519-SHA512"
)

type MLDSA44Ed25519PublicKey [MLDSA44Ed25519PublicKeySize]byte
type MLDSA44Ed25519PrivateKey [MLDSA44Ed25519PrivateKeySize]byte
type MLDSA44Ed25519Signature [MLDSA44Ed25519SignatureSize]byte

func (k *MLDSA44Ed25519PublicKey) Hash() Hash {
	return HashBytes(k[:])
}

func (k *MLDSA44Ed25519PublicKey) Bytes() []byte {
	return bytes.Clone(k[:])
}

func (k *MLDSA44Ed25519PublicKey) Equal(other PublicKey) bool {
	otherMLDSA44Ed25519, ok := other.(*MLDSA44Ed25519PublicKey)
	return ok && *k == *otherMLDSA44Ed25519
}

func (k *MLDSA44Ed25519PublicKey) Verify(msg []byte, sig Signature) bool {
	if got := len(sig); got != MLDSA44Ed25519SignatureSize {
		return false
	}
	mldsaSig, ed25519Sig := sig[:MLDSA44SignatureSize], sig[MLDSA44SignatureSize:]
	mldsaPub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), k[:MLDSA44PublicKeySize])
	if err != nil {
		return false
	}
	ed25519Pub := Ed25519PublicKey(k[MLDSA44PublicKeySize:])
	msg = mldsa44Ed25519Message(msg)
	return mldsa.Verify(mldsaPub, msg, mldsaSig,
		&mldsa.Options{Context: mldsa44Ed25519Label}) == nil &&
		ed25519Pub.Verify(msg, ed25519Sig)
}

type MLDSA44Ed25519Signer struct {
	mldsa   *mldsa.PrivateKey
	ed25519 Ed25519Signer
}

func NewMLDSA44Ed25519Signer(key *MLDSA44Ed25519PrivateKey) *MLDSA44Ed25519Signer {
	mldsaSecret, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), key[:MLDSA44PrivateKeySize])
	if err != nil {
		panic(fmt.Sprintf("failed to create MLDSA44 private key: %v", err))
	}
	ed25519Secret := Ed25519PrivateKey(key[MLDSA44PrivateKeySize:])
	return &MLDSA44Ed25519Signer{
		mldsa:   mldsaSecret,
		ed25519: *NewEd25519Signer(&ed25519Secret),
	}
}

func (s *MLDSA44Ed25519Signer) Sign(msg []byte) (Signature, error) {
	msg = mldsa44Ed25519Message(msg)
	mldsaSig, err := s.mldsa.Sign(nil, msg, &mldsa.Options{Context: mldsa44Ed25519Label})
	if err != nil {
		return nil, err
	}
	if got := len(mldsaSig); got != MLDSA44SignatureSize {
		return nil, fmt.Errorf("internal error, unexpected signature size %d: ", got)
	}
	ed25519Sig, err := s.ed25519.Sign(msg)
	if err != nil {
		return nil, err
	}
	if got := len(ed25519Sig); got != Ed25519SignatureSize {
		return nil, fmt.Errorf("internal error, unexpected signature size %d: ", got)
	}
	return bytes.Join([][]byte{mldsaSig, ed25519Sig}, nil), nil
}

func (s *MLDSA44Ed25519Signer) MLDSA44Ed25519Public() MLDSA44Ed25519PublicKey {
	mldsaPub := s.mldsa.Public().(*mldsa.PublicKey)
	ed25519Pub := s.ed25519.Ed25519Public()
	return MLDSA44Ed25519PublicKey(bytes.Join([][]byte{mldsaPub.Bytes(), ed25519Pub[:]}, nil))
}

func (s *MLDSA44Ed25519Signer) Public() PublicKey {
	pub := s.MLDSA44Ed25519Public()
	return &pub
}

func mldsa44Ed25519Message(msg []byte) []byte {
	const (
		prefix = "CompositeAlgorithmSignatures2025"
	)
	h := sha512.Sum512(msg)
	return bytes.Join([][]byte{
		[]byte(prefix),
		[]byte(mldsa44Ed25519Label),
		[]byte{0}, // Context length always zero.
		h[:],
	}, nil)
}
