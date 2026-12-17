package key

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"sigsum.org/sigsum-go/v2/internal/ssh"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
)

// Expects an Openssh public key (single-line format)
func ParsePublicKey(ascii string) (crypto.PublicKey, error) {
	pub, _, err := ParsePublicKeyWithPolicyName(ascii)
	if err != nil {
		return nil, err
	}
	return pub, err
}

// Expects an Openssh public key (single-line format)
func ParsePublicKeyWithPolicyName(ascii string) (crypto.PublicKey, string, error) {
	name, blob, policyName, err := ssh.ParsePublicKey(ascii)
	if err != nil {
		return nil, "", err
	}
	pub, err := blobToPublic(name, blob)
	return pub, policyName, err
}

// Convenience function to parse a key and require that it is of Ed25519 type.
func ParseEd25519PublicKey(ascii string) (*crypto.Ed25519PublicKey, error) {
	name, blob, _, err := ssh.ParsePublicKey(ascii)
	if err != nil {
		return nil, err
	}
	if name != ssh.Ed25519Name {
		return nil, fmt.Errorf("unexpected public key type %q", name)
	}
	return ssh.Ed25519PublicKeyFromBlob(blob)
}

// Supports two formats:
//   - Openssh private key
//   - Openssh public key, in which case ssh-agent is used to
//     access the corresponding private key.
//   - (Deprecated) Raw hex-encoded private key (RFC 8032)
//
// The second output is a resulting policy name, in case a
// "sigsum-policy=" option is found in the public key.
func ParsePrivateKey(ascii string) (crypto.Signer, string, error) {
	ascii = strings.TrimSpace(ascii)
	// Accepts public keys only in openssh format, since with raw
	// hex-encoded keys, we can't distinguish between public and
	// private keys.
	name, pubBlob, policyName, err := ssh.ParsePublicKey(ascii)
	if err == nil {
		publicKey, err := blobToPublic(name, pubBlob)
		if err != nil {
			return nil, "", err
		}
		c, err := ssh.Connect()
		if err != nil {
			return nil, "", fmt.Errorf("only public key available, and no ssh-agent: %v", err)
		}
		signer, err := c.NewSigner(name, publicKey)
		return signer, policyName, err
	}
	// ParsePublic failed, assume private key case
	name, _, priv, err := ssh.ParsePrivateKeyFile([]byte(ascii))
	if err == ssh.ErrNotPEM {
		// TODO: Delete support for raw keys.
		signer, err := crypto.Ed25519SignerFromHex(ascii)
		return signer, policyName, err
	}
	switch name {
	case ssh.Ed25519Name:
		signer, err := ssh.Ed25519SignerFromBlob(priv)
		return signer, "", err
	case ssh.MLDSA44Name:
		signer, err := ssh.MLDSA44SignerFromBlob(priv)
		return signer, "", err
	default:
		return nil, "", fmt.Errorf("unsupported key type %q", name)
	}
}

func ReadPublicKeyFile(fileName string) (crypto.PublicKey, error) {
	key, _, err := ReadPublicKeyFileWithPolicyName(fileName)
	return key, err
}

func ReadPublicKeyFileWithPolicyName(fileName string) (crypto.PublicKey, string, error) {
	contents, err := os.ReadFile(fileName)
	if err != nil {
		return nil, "", err
	}
	key, policyName, err := ParsePublicKeyWithPolicyName(string(contents))
	if err != nil {
		return nil, "", fmt.Errorf("parsing public key file %q failed: %v",
			fileName, err)
	}
	return key, policyName, nil
}

// Convenience function to read a key and require that it is of Ed25519 type.
func ReadEd25519PublicKeyFile(fileName string) (*crypto.Ed25519PublicKey, error) {
	key, err := ReadPublicKeyFile(fileName)
	if err != nil {
		return nil, err
	}
	ed25519Key, ok := key.(*crypto.Ed25519PublicKey)
	if !ok {
		return nil, fmt.Errorf("unexpected public key type %T", key)
	}
	return ed25519Key, nil
}

// This function returns public keys along with (optionally) a single
// policy name extracted from the pubkeys file. The getPolicy argument
// determines if a policy name is to be returned. If getPolicy is true
// and a policy name is present in any of the pubkeys, then this function
// requires that the same policy name is given for all pubkeys.
func parsePublicKeys(f io.Reader, getPolicy bool) (map[crypto.Hash]crypto.PublicKey, string, error) {
	keys := make(map[crypto.Hash]crypto.PublicKey)
	var policyNames []string
	scanner := bufio.NewScanner(f)
	var n int
	for scanner.Scan() {
		n++
		line := scanner.Text()
		// Mirror openssh implementation. Skip lines that
		// start with '#', or are completely empty. All other
		// lines must be valid key lines.
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		key, policyName, err := ParsePublicKeyWithPolicyName(line)
		if err != nil {
			return nil, "", fmt.Errorf("invalid public key on line %d: %v", n, err)
		}
		keyHash := key.Hash()
		if _, has := keys[keyHash]; has {
			return nil, "", fmt.Errorf("duplicate public key on line %d", n)
		}
		keys[keyHash] = key
		policyNames = append(policyNames, policyName)
	}
	if err := scanner.Err(); err != nil {
		return nil, "", err
	}
	if len(keys) == 0 {
		return nil, "", fmt.Errorf("no public keys found")
	}
	if !getPolicy {
		return keys, "", nil
	}
	// Require all policyNames to be identical
	policyName := policyNames[0]
	for _, name := range policyNames {
		if name != policyName {
			return nil, "", fmt.Errorf("conflicting policy names found in pubkeys: %q != %q", name, policyName)
		}
	}
	return keys, policyName, nil
}

// ParsePublicKeys reads and parses public keys from r in OpenSSH authorized_keys format.
// All keys must be of type ssh-ed25519 and it is an error if r contains duplicate keys or no keys at all.
func ParsePublicKeys(r io.Reader) (map[crypto.Hash]crypto.PublicKey, error) {
	keys, _, err := parsePublicKeys(r, false)
	return keys, err
}

// ReadPublicKeysFile is like ParsePublicKeys but reads from the named file.
func ReadPublicKeysFile(fileName string) (map[crypto.Hash]crypto.PublicKey, error) {
	f, err := os.Open(fileName)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	keys, err := ParsePublicKeys(f)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", fileName, err)
	}
	return keys, err
}

// ParsePublicKeysWithPolicy is like ParsePublicKeys but also returns a single policy name extracted from the pubkeys file.
// If a policy name is present in any of the pubkeys, then this function requires that the same policy name is given for all pubkeys.
// The returned policy name is the empty string if no key specifies one.
func ParsePublicKeysWithPolicy(r io.Reader) (map[crypto.Hash]crypto.PublicKey, string, error) {
	return parsePublicKeys(r, true)
}

// ReadPublicKeysFileWithPolicy is like ParsePublicKeysWithPolicy but reads from the named file.
func ReadPublicKeysFileWithPolicy(fileName string) (map[crypto.Hash]crypto.PublicKey, string, error) {
	f, err := os.Open(fileName)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	signer, policy, err := ParsePublicKeysWithPolicy(f)
	if err != nil {
		return nil, "", fmt.Errorf("parse %q: %w", fileName, err)
	}
	return signer, policy, nil
}

// The second output is a resulting policy name, in case a
// "sigsum-policy=" option is found in the public key.
func ReadPrivateKeyFileWithPolicy(fileName string) (crypto.Signer, string, error) {
	contents, err := os.ReadFile(fileName)
	if err != nil {
		return nil, "", err
	}
	signer, policyName, err := ParsePrivateKey(string(contents))
	if err != nil {
		return nil, "", fmt.Errorf("parsing private key file %q failed: %v",
			fileName, err)
	}
	return signer, policyName, nil
}

func ReadPrivateKeyFile(fileName string) (crypto.Signer, error) {
	signer, _, err := ReadPrivateKeyFileWithPolicy(fileName)
	return signer, err
}

func blobToPublic(name string, blob []byte) (crypto.PublicKey, error) {
	switch name {
	case ssh.Ed25519Name:
		return ssh.Ed25519PublicKeyFromBlob(blob)
	case ssh.MLDSA44Name:
		return ssh.MLDSA44PublicKeyFromBlob(blob)
	default:
		return nil, fmt.Errorf("unsupported key type %q", name)
	}
}
