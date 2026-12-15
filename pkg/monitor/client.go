package monitor

import (
	"context"
	"fmt"
	"slices"

	"sigsum.org/sigsum-go/v2/pkg/api"
	"sigsum.org/sigsum-go/v2/pkg/client"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
	"sigsum.org/sigsum-go/v2/pkg/merkle"
	"sigsum.org/sigsum-go/v2/pkg/requests"
	"sigsum.org/sigsum-go/v2/pkg/types"
)

// A monitoringLogClient can retrieve tree heads and leaves from a log,
// and it verifies consistency and inclusion of anything it returns.
type monitoringLogClient struct {
	logKey crypto.Ed25519PublicKey // Identifies the log monitored.
	client api.Log
}

func newMonitoringLogClient(logKey *crypto.Ed25519PublicKey, URL string) *monitoringLogClient {
	return &monitoringLogClient{
		logKey: *logKey,
		client: client.New(client.Config{URL: URL, UserAgent: "sigsum-monitor"}),
	}
}

// Request log's tree head, and check that it is consistent with local
// state. TODO: Figure out cosignatures should be processed; it would
// make some sense to return a CosignedTreeHead but where only
// properly verified cosignatures are kept.
func (c *monitoringLogClient) getTreeHead(ctx context.Context, treeHead *merkle.TreeHead) (types.SignedTreeHead, error) {
	cth, err := c.client.GetTreeHead(ctx)
	if err != nil {
		return types.SignedTreeHead{}, newAlert(AlertLogError, "get-tree-head failed: %w", err)
	}
	// For now, only check log's signature. TODO: Also check cosignatures.
	if !cth.Verify(&c.logKey) {
		return types.SignedTreeHead{}, newAlert(AlertInvalidLogSignature, "log signature invalid")
	}
	if cth.Size < treeHead.Size {
		return types.SignedTreeHead{}, newAlert(AlertInconsistentTreeHead, "monitored log has shrunk, size %d, previous size %d", cth.Size, treeHead.Size)
	}
	proof, err := c.client.GetConsistencyProof(ctx, requests.ConsistencyProof{OldSize: treeHead.Size, NewSize: cth.Size})
	if err != nil {
		return types.SignedTreeHead{}, newAlert(AlertLogError, "get-consistency-proof failed: %w", err)
	}
	if err := proof.Verify(treeHead, &cth.TreeHead); err != nil {
		return types.SignedTreeHead{}, newAlert(AlertInconsistentTreeHead, "consistency proof not valid: %w", err)
	}
	return cth.SignedTreeHead, nil
}

// Caches compact range up to previous leaf. Valid only for
// retrieving the next range starting at LeafIndex + 1
type getLeavesState struct {
	size   uint64
	cRange merkle.CompactRange
}

// Retrieves at most count leaves, starting at index, and check that
// they are included in the latest retrieved tree head.
func (c *monitoringLogClient) getLeaves(ctx context.Context, state *getLeavesState, treeHead *merkle.TreeHead, req requests.Leaves) ([]types.Leaf, *getLeavesState, error) {
	leaves, err := c.client.GetLeaves(ctx, req)
	if err != nil {
		return nil, nil, newAlert(AlertLogError, "get-leaves request %v failed: %w", req, err)
	}
	if len(leaves) == 0 {
		return nil, nil, newAlert(AlertLogError, "unexpected empty response from get-leaves, at %d", req.StartIndex)
	}
	start := req.StartIndex
	end := req.StartIndex + uint64(len(leaves))

	leafHashes := make([]crypto.Hash, 0, len(leaves))
	for _, leaf := range leaves {
		leafHashes = append(leafHashes, leaf.ToHash())
	}

	if state != nil {
		if state.size != req.StartIndex {
			panic(fmt.Sprintf("invalid state, Size (%d), StartIndex (%d) should be the same",
				state.size, req.StartIndex))
		}
	} else {
		proof, err := c.client.GetInclusionProof(ctx,
			requests.InclusionProof{Size: treeHead.Size, LeafHash: leafHashes[0]})
		if err != nil {
			return nil, nil, newAlert(AlertLogError, "get-inclusion-proof failed: %w", err)
		}
		if proof.LeafIndex != start {
			return nil, nil, newAlert(AlertLogError, "unexpected get-inclusion-proof index, got %d, want %d", proof.LeafIndex, start)
		}
		if err := proof.Verify(&leafHashes[0], treeHead); err != nil {
			return nil, nil, newAlert(AlertLogError, "inclusion proof for leaf %d not valid", proof.LeafIndex)
		}
		cRange := proofToCompactRange(&proof, treeHead.Size)
		state = &getLeavesState{size: proof.LeafIndex, cRange: cRange}
	}
	cRange := state.cRange.Append(state.size, leafHashes)

	proof, err := c.client.GetConsistencyProof(ctx,
		requests.ConsistencyProof{OldSize: end, NewSize: treeHead.Size})
	if err != nil {
		return nil, nil, newAlert(AlertLogError, "get-consistency-proof failed: %w", err)
	}
	if err := proof.Verify(&merkle.TreeHead{Size: end, RootHash: cRange.Root()}, treeHead); err != nil {
		return nil, nil, newAlert(AlertLogError, "consistency proof for size %d not valid", end)
	}

	return leaves, &getLeavesState{size: end, cRange: cRange}, nil
}

func proofToCompactRange(pr *types.InclusionProof, size uint64) merkle.CompactRange {
	// Extract all the left siblings; they make up the compact
	// range for the prefix up to but not including the leaf for
	// which we have the inclusion proof. But in reverse order.
	cRange := merkle.CompactRange{}
	for fn, sn, path := pr.LeafIndex, size-1, pr.Path; sn > 0; fn, sn = fn>>1, sn>>1 {
		if (fn & 1) == 1 {
			cRange = append(cRange, path[0])
			path = path[1:]
		} else if fn < sn {
			path = path[1:]
		}
	}
	slices.Reverse(cRange)
	return cRange
}
