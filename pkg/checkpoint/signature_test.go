package checkpoint

import (
	"bytes"
	"strings"
	"testing"

	"sigsum.org/sigsum-go/v2/pkg/crypto"
)

func TestNewLogKeyId(t *testing.T) {
	keyId := NewLogKeyId("example.org/log", &crypto.Ed25519PublicKey{})
	hash := crypto.HashBytes(bytes.Join([][]byte{
		[]byte("example.org/log"),
		[]byte{0xA, 0x1},
		make([]byte, 32)}, nil))
	if !bytes.Equal(keyId[:], hash[:4]) {
		t.Errorf("unexpected key id: got: %x, want: truncation of hash %x",
			keyId, hash)
	}
}

func TestWriteEd25519Signature(t *testing.T) {
	origin := "example.org/log"
	keyId := KeyId{117, 230, 157, 109}             // Base64 "deadb..."
	signature := crypto.Ed25519Signature{231, 159} // "...eef"
	want := `
— example.org/log deadbeefAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
`[1:]
	buf := bytes.Buffer{}
	if err := WriteEd25519Signature(&buf, origin, keyId, &signature); err != nil {
		t.Fatal(err)
	}

	if got := buf.String(); got != want {
		t.Errorf("failed, got:\n%q\nwant:\n%q\n", got, want)
	}
}

func TestParseNoteSignature(t *testing.T) {
	sig := crypto.Ed25519Signature{231, 159}
	for _, table := range []struct {
		in     string
		name   string
		id     KeyId
		blob   []byte
		errMsg string
	}{
		{
			in:   "— example.org/log deadbeefAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			name: "example.org/log",
			id:   KeyId{117, 230, 157, 109},
			blob: sig[:],
		},
		{
			in:   "— example.org/log2 deadbeefAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			name: "example.org/log2",
			id:   KeyId{117, 230, 157, 109},
			blob: sig[:],
		},
		{
			in:     "— example.org/log deadbeefAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			errMsg: "illegal base64 data",
		},
		{
			in:   "— example.org/log deadbeefAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			name: "example.org/log",
			id:   KeyId{117, 230, 157, 109},
			blob: sig[:crypto.Ed25519SignatureSize-2],
		},
		{
			in:   "— example.org/log deadbeef",
			name: "example.org/log",
			id:   KeyId{117, 230, 157, 109},
			blob: sig[:2],
		},
		{
			in:     "—  example.org/log deadbeefAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			errMsg: "invalid signature line",
		},
	} {
		name, keyId, blob, err := parseNoteSignature(table.in)
		if table.errMsg != "" {
			if err == nil || !strings.Contains(err.Error(), table.errMsg) {
				t.Errorf("expected err %q on input %q, got %v", table.errMsg, table.in, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("failed on input %q: %v", table.in, err)
			continue
		}

		if got, want := name, table.name; got != want {
			t.Errorf("bad key name on input %q, got %v, want %v", table.in, got, want)
		}
		if got, want := keyId, table.id; got != want {
			t.Errorf("bad key id on input %q, got %v, want %v", table.in, got, want)
		}
		if got, want := blob, table.blob; !bytes.Equal(got, want) {
			t.Errorf("bad signature blob on input %q, got %v, want %v", table.in, got, want)
		}
	}
}
