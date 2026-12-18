// The checkpoint package implements the subset of the "checkpoint"
// specification needed for interaction between a Sigsum log and its
// witnesses.
// https://github.com/C2SP/C2SP/blob/tlog-checkpoint/v1.0.0-rc.1/tlog-checkpoint.md
//
// This package aims to let a Sigsum log interact successfully with
// any witness conforming to the checkpoint spec. However, the current
// implementation enforces some additional requirements on logs (which
// are always satisfied by Sigsum logs):
//
// * The log’s key name on its signature line MUST match the origin
//   line. (In contrast to the spec, where this is a SHOULD).
//
// * There must be no extension lines.
//
// * There must be a single signature line with the origin as key
//   name, or rather, a single line where (i) the key name equals the
//   origin and (ii) the signature size is appropriate for an Ed25519
//   signature.
//
// Hence, a witness based on this package, in its current state, will
// not support logs where the origin line differs from the log's key
// name (e.g., the go checksum database, with an origin line "go.sum
// database tree" which isn't a syntactically valid key name), or
// logs that sign their checkpoints using multiple Ed25519 signatures,
// e.g., for key rotation.

package checkpoint

import (
	"encoding/base64"
	"fmt"
	"io"
	"slices"

	"sigsum.org/sigsum-go/v2/pkg/ascii"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
	"sigsum.org/sigsum-go/v2/pkg/merkle"
)

const (
	// An implementation of the signed note spec MUST support at
	// least 16 signature lines.
	signatureLimit = 16

	ContentTypeTlogSize = "text/x.tlog.size"
)

type Checkpoint struct {
	merkle.TreeHead
	Origin string // Checkpoint origin
	// Represents the log's own signature on the checkpoint, i.e.,
	// a signature line where the key name equals the checkpoint
	// origin.
	Signature    crypto.Ed25519Signature
	KeyId        KeyId // The key id associated with Signature
	Cosignatures []CosignatureLine
}

func (cp *Checkpoint) Equal(other *Checkpoint) bool {
	return cp.TreeHead == other.TreeHead &&
		cp.Origin == other.Origin &&
		cp.Signature == other.Signature &&
		cp.KeyId == other.KeyId &&
		slices.Equal(cp.Cosignatures, other.Cosignatures)
}

// Produces the checkpoint body, i.e., the data to be signed when
// represented as a "signed note".
func FormatCheckpointBody(origin string, th *merkle.TreeHead) string {
	return fmt.Sprintf("%s\n%d\n%s\n",
		origin, th.Size,
		base64.StdEncoding.EncodeToString(th.RootHash[:]))
}

func SignTreeHead(signer crypto.Signer, origin string, th *merkle.TreeHead) (crypto.Ed25519Signature, error) {
	return signEd25519(signer, []byte(FormatCheckpointBody(origin, th)))
}

func VerifyTreeHead(key *crypto.Ed25519PublicKey, origin string, th *merkle.TreeHead, signature crypto.Signature) bool {
	return key.Verify([]byte(FormatCheckpointBody(origin, th)), signature)
}

func (cp *Checkpoint) ToASCII(w io.Writer) error {
	if _, err := fmt.Fprintf(w, "%s\n", FormatCheckpointBody(cp.Origin, &cp.TreeHead)); err != nil {
		return err
	}
	if err := WriteEd25519Signature(w, cp.Origin, cp.KeyId, &cp.Signature); err != nil {
		return err
	}
	for _, csl := range cp.Cosignatures {
		if err := csl.ToASCII(w); err != nil {
			return err
		}
	}
	return nil
}

// The keyName identifies the signature line of interest. If keyName
// is the empty string, use the checkpoint's origin. Intended for
// interop tests with non-Sigsum checkpoints.
func (cp *Checkpoint) parseWithKeyName(p *ascii.LineReader, keyName string) error {
	origin, err := p.GetLine()
	if err != nil {
		return err
	}

	cp.Origin = origin

	sizeLine, err := p.GetLine()
	if err != nil {
		return err
	}
	cp.TreeHead.Size, err = ascii.IntFromDecimal(sizeLine)
	if err != nil {
		return err
	}
	hashLine, err := p.GetLine()
	if err != nil {
		return err
	}
	cp.TreeHead.RootHash, err = crypto.HashFromBase64(hashLine)
	if err != nil {
		return fmt.Errorf("invalid checkpoint, bad root hash %q: %v", hashLine, err)
	}

	if err := p.GetEmptyLine(); err != nil {
		return fmt.Errorf("invalid checkpoint, root hash not followed by an empty line")
	}

	if keyName == "" {
		keyName = cp.Origin
	}
	signatureCount := 0
	found := false
	for {
		line, err := p.GetLine()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		signatureCount++
		if signatureCount > signatureLimit {
			return fmt.Errorf("invalid checkpoint, too many signatures")
		}
		name, keyId, blob, err := parseNoteSignature(line)
		if err != nil {
			return fmt.Errorf("invalid signature line %d: %s", signatureCount, err)
		}
		if name == keyName && len(blob) == crypto.Ed25519SignatureSize {
			if found {
				return fmt.Errorf("duplicate log signature on line %d: %s", signatureCount, err)
			}
			cp.KeyId = keyId
			cp.Signature = crypto.Ed25519Signature(blob)
			found = true
		} else if cs, ok := cosignatureFromBlob(blob); ok {
			// Looks like a cosignature.
			cp.Cosignatures = append(cp.Cosignatures,
				CosignatureLine{
					KeyName:     name,
					KeyId:       keyId,
					Cosignature: cs,
				})
		}
	}
	if !found {
		return fmt.Errorf("invalid checkpoint, %d signature lines, but no log signature", signatureCount)
	}
	return nil
}

func (cp *Checkpoint) fromASCIIWithKeyName(r io.Reader, keyName string) error {
	p := ascii.NewLineReader(r)
	return cp.parseWithKeyName(&p, keyName)
}

func (cp *Checkpoint) Parse(p *ascii.LineReader) error {
	return cp.parseWithKeyName(p, "")
}

func (cp *Checkpoint) FromASCII(r io.Reader) error {
	p := ascii.NewLineReader(r)
	return cp.Parse(&p)
}

func (cp *Checkpoint) Verify(publicKey *crypto.Ed25519PublicKey) error {
	if cp.KeyId != NewLogKeyId(cp.Origin, publicKey) {
		return fmt.Errorf("unexpected checkpoint key id")
	}
	if !VerifyTreeHead(publicKey, cp.Origin, &cp.TreeHead, cp.Signature[:]) {
		return fmt.Errorf("invalid checkpoint signature")
	}
	return nil
}

func (cp *Checkpoint) Cosign(signer crypto.Signer, timestamp uint64) (Cosignature, error) {
	return Cosign(signer, cp.Origin, &cp.TreeHead, timestamp)
}

func (cp *Checkpoint) VerifyCosignature(publicKey *crypto.Ed25519PublicKey, cosignature *Cosignature) bool {
	return cosignature.Verify(publicKey, cp.Origin, &cp.TreeHead)
}

// Returns a verified cosignature identified by public key. The key
// name on the signature line is ignored, except that it is used to
// construct the key id.
func (cp *Checkpoint) VerifyCosignatureByKey(publicKey *crypto.Ed25519PublicKey) (Cosignature, error) {
	for _, signature := range cp.Cosignatures {
		if keyId := NewWitnessKeyId(signature.KeyName, publicKey); signature.KeyId != keyId {
			continue
		}
		if !cp.VerifyCosignature(publicKey, &signature.Cosignature) {
			return Cosignature{}, fmt.Errorf("cosignature not valid")
		}

		return signature.Cosignature, nil
	}
	return Cosignature{}, fmt.Errorf("no cosignature for given key")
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
