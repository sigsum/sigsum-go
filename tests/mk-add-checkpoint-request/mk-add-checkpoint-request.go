package main

// Program to generate a witness add-checkpoint request, from a
// deterministically built tree.
import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"

	"sigsum.org/sigsum-go/v2/pkg/checkpoint"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
	"sigsum.org/sigsum-go/v2/pkg/key"
	"sigsum.org/sigsum-go/v2/pkg/merkle"
	"sigsum.org/sigsum-go/v2/pkg/types"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 3 {
		log.Fatalf("Usage: %s old-size new-size < private-key",
			os.Args[0])
	}
	oldSize, err := strconv.ParseUint(os.Args[1], 10, 63)
	if err != nil || oldSize < 0 {
		log.Fatalf("Invalid old size %q", os.Args[1])
	}
	newSize, err := strconv.ParseUint(os.Args[2], 10, 63)
	if err != nil || newSize < oldSize {
		log.Fatalf("Invalid old size %q", os.Args[1])
	}

	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		log.Fatalf("reading key from stdin failed: %v", err)
	}
	ascii := string(data)
	signer, _, err := key.ParsePrivateKey(ascii)
	if err != nil {
		log.Fatalf("parsing public key failed: %v", err)
	}
	publicKey := signer.Public()
	publicEd25519, ok := publicKey.(*crypto.Ed25519PublicKey)
	if !ok {
		log.Fatalf("Unexpected type %T for signing key", publicKey)
	}

	t := merkle.NewTree()
	for i := uint64(0); i < newSize; i++ {
		h := crypto.Hash{}
		binary.BigEndian.PutUint64(h[:8], i)
		if !t.AddLeafHash(&h) {
			log.Fatalf("Unexpected leaf duplicate for leaf %d", i)
		}
	}
	th := merkle.TreeHead{Size: t.Size(), RootHash: t.GetRootHash()}
	if th.Size != newSize {
		panic("internal error")
	}
	sth, err := types.SignTreeHead(signer, &th)
	if err != nil {
		log.Fatal(err)
	}

	proof, err := t.ProveConsistency(oldSize, newSize)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := fmt.Printf("old %d\n", oldSize); err != nil {
		log.Fatal(err)
	}
	if err := (&types.ConsistencyProof{Path: proof}).ToBase64(os.Stdout); err != nil {
		log.Fatal(err)
	}
	if _, err := fmt.Printf("\n"); err != nil {
		log.Fatal(err)
	}

	origin := types.SigsumCheckpointOrigin(publicEd25519)

	if err := (&checkpoint.Checkpoint{
		TreeHead:  sth.TreeHead,
		Signature: sth.Signature,
		Origin:    origin,
		KeyId:     checkpoint.NewLogKeyId(origin, publicEd25519),
	}).ToASCII(os.Stdout); err != nil {
		log.Fatal(err)
	}
}
