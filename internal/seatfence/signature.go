package seatfence

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// The signature format is the sibling project's, with seatfence's own prefix so that a
// signature made for one tool is not valid for the other.
const (
	signedPrefix    = "seatfence-policy-v1\n"
	signatureHeader = "seatfence-signature-v1"
)

var keyIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// VerifySignature checks the detached Ed25519 signature of a policy's bytes.
func VerifySignature(policy []byte, sigFile, keysFile string) error {
	keys, err := readTrustedKeys(keysFile)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(sigFile)
	if err != nil {
		return fmt.Errorf("no signature file: %w", err)
	}
	lines := strings.Split(string(raw), "\n")
	if len(lines) != 4 || lines[3] != "" || lines[0] != signatureHeader ||
		!strings.HasPrefix(lines[1], "key: ") || !strings.HasPrefix(lines[2], "signature: ") {
		return errors.New("the signature file does not have the expected three lines")
	}
	id := strings.TrimPrefix(lines[1], "key: ")
	key, ok := keys[id]
	if !ok {
		return fmt.Errorf("key %q is not a trusted key", id)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(lines[2], "signature: "))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("the signature is not 64 bytes of base64")
	}
	if !ed25519.Verify(key, append([]byte(signedPrefix), policy...), sig) {
		return errors.New("the signature does not match the policy")
	}
	return nil
}

// readTrustedKeys reads "<key id> <base64 public key>" lines; empty lines and lines
// starting with # are skipped.
func readTrustedKeys(file string) (map[string]ed25519.PublicKey, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("cannot read the trusted keys: %w", err)
	}
	keys := map[string]ed25519.PublicKey{}
	for n, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, b64, ok := strings.Cut(line, " ")
		key, err := base64.StdEncoding.Strict().DecodeString(b64)
		if !ok || !keyIDRE.MatchString(id) || err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("trusted keys line %d is not \"<key id> <base64 key>\"", n+1)
		}
		if _, dup := keys[id]; dup {
			return nil, fmt.Errorf("trusted keys: key id %q appears twice", id)
		}
		keys[id] = key
	}
	return keys, nil
}

// NewSigningKey writes a new Ed25519 private key as PEM (mode 600; an existing file is
// not replaced) and returns its line for a trusted keys file.
func NewSigningKey(id, file string) (string, error) {
	if !keyIDRE.MatchString(id) {
		return "", errors.New("the key id must be lower-case letters, digits and hyphens")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		return "", err
	}
	return id + " " + base64.StdEncoding.EncodeToString(pub), nil
}

// SignPolicy writes <policy>.sig with the key in a PEM file (PKCS#8, as openssl and
// NewSigningKey write it).
func SignPolicy(policyFile, id, keyFile string) error {
	if !keyIDRE.MatchString(id) {
		return errors.New("the key id must be lower-case letters, digits and hyphens")
	}
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return fmt.Errorf("cannot read the key: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return errors.New("the key file is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	priv, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return errors.New("the key file holds no Ed25519 private key")
	}
	policy, err := os.ReadFile(policyFile)
	if err != nil {
		return fmt.Errorf("cannot read the policy: %w", err)
	}
	sig := ed25519.Sign(priv, append([]byte(signedPrefix), policy...))
	out := fmt.Sprintf("%s\nkey: %s\nsignature: %s\n", signatureHeader, id, base64.StdEncoding.EncodeToString(sig))
	return os.WriteFile(policyFile+".sig", []byte(out), 0o644)
}
