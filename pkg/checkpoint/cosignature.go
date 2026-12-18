package checkpoint

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"sigsum.org/sigsum-go/v2/pkg/ascii"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
	"sigsum.org/sigsum-go/v2/pkg/merkle"
)

const (
	CosignatureNamespace = "cosignature/v1"
)

type Cosignature struct {
	Timestamp uint64
	Signature crypto.Ed25519Signature
}

func Cosign(signer crypto.Signer, origin string, th *merkle.TreeHead, timestamp uint64) (Cosignature, error) {
	sig, err := signEd25519(signer, []byte(toCosignedData(origin, th, timestamp)))
	if err != nil {
		return Cosignature{}, err
	}
	return Cosignature{Timestamp: timestamp, Signature: sig}, nil
}

func (cs *Cosignature) Verify(key crypto.PublicKey, origin string, th *merkle.TreeHead) bool {
	return key.Verify([]byte(toCosignedData(origin, th, cs.Timestamp)), cs.Signature[:])
}

// Represents a checkpoint cosignature line.
type CosignatureLine struct {
	KeyName string
	KeyId   KeyId
	Cosignature
}

func (csl *CosignatureLine) ToASCII(w io.Writer) error {
	timestamp := [8]byte{}
	binary.BigEndian.PutUint64(timestamp[:], csl.Timestamp)
	return writeNoteSignature(w,
		csl.KeyName, csl.KeyId, bytes.Join([][]byte{timestamp[:], csl.Signature[:]}, nil))
}

func cosignatureFromBlob(blob []byte) (Cosignature, bool) {
	if len(blob) != 8+crypto.Ed25519SignatureSize {
		return Cosignature{}, false
	}
	return Cosignature{
		Timestamp: binary.BigEndian.Uint64(blob[:8]),
		Signature: crypto.Ed25519Signature(blob[8:]),
	}, true
}

func CosignatureLinesFromASCII(r io.Reader) ([]CosignatureLine, error) {
	p := ascii.NewLineReader(r)
	var res []CosignatureLine

	for {
		line, err := p.GetLine()
		if err == io.EOF {
			return res, nil
		}
		if err != nil {
			return nil, err
		}
		name, keyId, blob, err := parseNoteSignature(line)
		if err != nil {
			return nil, err
		}
		if cs, ok := cosignatureFromBlob(blob); ok {
			res = append(res, CosignatureLine{
				KeyName:     name,
				KeyId:       keyId,
				Cosignature: cs,
			})
		}
	}
}

func toCosignedData(origin string, th *merkle.TreeHead, timestamp uint64) string {
	return fmt.Sprintf("%s\ntime %d\n%s",
		CosignatureNamespace, timestamp,
		FormatCheckpointBody(origin, th))
}
