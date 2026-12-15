package ssh

import (
	"encoding/base64"
	"fmt"
	"io"
	"strings"
)

func readPublicKey(r io.Reader) (string, []byte, error) {
	name, err := readString(r)
	if err != nil {
		return "", nil, err
	}
	blob, err := readString(r)
	if err != nil {
		return "", nil, err
	}
	return string(name), blob, nil
}

// This function checks for policy name option on the form
// sigsum-policy="foo", following the format of option
// specifications found in the "AUTHORIZED_KEYS FILE FORMAT"
// section of the sshd man page
func getPolicy(field string) (string, error) {
	quotedPolicyName, found := strings.CutPrefix(field, "sigsum-policy=")
	if !found {
		return "", nil
	}
	// First and last character must be quotation marks
	if len(quotedPolicyName) < 3 {
		return "", fmt.Errorf("failed to extract policy name from string %q - too short", field)
	}
	name, found := strings.CutPrefix(quotedPolicyName, "\"")
	if !found {
		return "", fmt.Errorf("failed to extract policy name from string %q - initial quotation mark not found", field)
	}
	name, found = strings.CutSuffix(name, "\"")
	if !found {
		return "", fmt.Errorf("failed to extract policy name from string %q - final quotation mark not found", field)
	}
	if strings.ContainsAny(name, "\"'\\ \n") {
		return "", fmt.Errorf("failed to extract policy name from string %q - name contains forbidden character", field)
	}
	return name, nil
}

// Returns public key and policy name, in case a "sigsum-policy=" option is found
func ParsePublicKey(asciiKey string) (string, []byte, string, error) {
	// Split into fields, recognizing exclusively ascii space and TAB
	fields := strings.FieldsFunc(asciiKey, func(c rune) bool {
		return c == ' ' || c == '\t'
	})
	if len(fields) < 2 {
		return "", nil, "", fmt.Errorf("invalid public key, splitting line failed")
	}
	policyName, err := getPolicy(fields[0])
	if err != nil {
		return "", nil, "", err
	}
	if policyName != "" {
		fields = fields[1:]
		if len(fields) < 2 {
			return "", nil, "", fmt.Errorf("invalid public key after stripping policy")
		}
	}
	name := fields[0]
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return "", nil, "", err
	}
	pubkeyBlob, err := parseBytes(blob, nil, func(r io.Reader) ([]byte, error) {
		innerName, blob, err := readPublicKey(r)
		if err != nil {
			return nil, err
		}
		if name != innerName {
			return nil, fmt.Errorf("inconsistent public key type, outer name %q, inner name %q", name, innerName)
		}
		return blob, nil
	})
	return name, pubkeyBlob, policyName, err
}

func formatPublicKey(name string, blob []byte) string {
	return fmt.Sprintf("%s %s %s\n", name,
		base64.StdEncoding.EncodeToString(serializePair(name, blob)), "sigsum key")
}
