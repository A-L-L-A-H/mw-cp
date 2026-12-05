package addon

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	pkgaddon "moonwitness-control-plane/pkg/addon"
)

var (
	ErrUnsignedManifest = errors.New("unsigned manifest: signature and digest are required in production")
	ErrDigestMismatch   = errors.New("manifest digest mismatch: content was modified or tampered")
	ErrInvalidSignature = errors.New("invalid manifest ed25519 signature")
	ErrMissingPublicKey = errors.New("missing trusted public key for signature verification")
)

// DevUnsignedAllowed returns true if MW_DEV_UNSIGNED_ADDONS is set to "1" or "true".
func DevUnsignedAllowed() bool {
	v := os.Getenv("MW_DEV_UNSIGNED_ADDONS")
	return v == "1" || strings.ToLower(v) == "true"
}

// LoadManifest reads a YAML or JSON manifest from the specified file path and validates it.
func LoadManifest(path string) (*pkgaddon.Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest file %q: %w", path, err)
	}
	return LoadManifestBytes(data)
}

// LoadManifestBytes parses raw YAML or JSON bytes into a Manifest struct.
func LoadManifestBytes(data []byte) (*pkgaddon.Manifest, error) {
	var m pkgaddon.Manifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("unmarshal manifest: %w", err)
	}
	if err := m.ValidateBasic(); err != nil {
		return nil, fmt.Errorf("validate manifest: %w", err)
	}
	return &m, nil
}

// VerifyManifest checks the SHA-256 digest and ed25519 signature of the manifest.
// If MW_DEV_UNSIGNED_ADDONS=1 is enabled, missing or invalid signatures are permitted
// with a dev warning. In production mode, verification is strictly enforced.
func VerifyManifest(m *pkgaddon.Manifest, trustedPubKey ed25519.PublicKey) error {
	calculatedDigest, err := m.CalculateDigest()
	if err != nil {
		return fmt.Errorf("failed calculating canonical digest: %w", err)
	}

	devMode := DevUnsignedAllowed()

	// Check digest
	if m.Digest == "" {
		if devMode {
			return nil
		}
		return ErrUnsignedManifest
	}

	if !strings.EqualFold(m.Digest, calculatedDigest) {
		return fmt.Errorf("%w: expected %s, calculated %s", ErrDigestMismatch, m.Digest, calculatedDigest)
	}

	// Check signature
	if m.Signature == "" {
		if devMode {
			return nil
		}
		return ErrUnsignedManifest
	}

	// Resolve public key
	var pubKey ed25519.PublicKey
	if len(trustedPubKey) == ed25519.PublicKeySize {
		pubKey = trustedPubKey
	} else if m.PublicKey != "" {
		pkBytes, err := decodeBytes(m.PublicKey)
		if err != nil {
			return fmt.Errorf("decode manifest public_key: %w", err)
		}
		if len(pkBytes) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid public_key length: got %d, expected %d", len(pkBytes), ed25519.PublicKeySize)
		}
		pubKey = ed25519.PublicKey(pkBytes)
	} else {
		if devMode {
			return nil
		}
		return ErrMissingPublicKey
	}

	// Decode signature
	sigBytes, err := decodeBytes(m.Signature)
	if err != nil {
		if devMode {
			return nil
		}
		return fmt.Errorf("decode signature: %w", err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		if devMode {
			return nil
		}
		return fmt.Errorf("invalid signature length: got %d, expected %d", len(sigBytes), ed25519.SignatureSize)
	}

	// Verification against canonical bytes
	canonical, err := m.CanonicalBytes()
	if err != nil {
		return fmt.Errorf("canonical bytes generation: %w", err)
	}

	if !ed25519.Verify(pubKey, canonical, sigBytes) {
		if devMode {
			return nil
		}
		return ErrInvalidSignature
	}

	return nil
}

// SignManifest computes the canonical SHA-256 digest, sets m.Digest,
// signs the canonical bytes with the provided ed25519 private key,
// and sets m.Signature and m.PublicKey in hexadecimal.
func SignManifest(m *pkgaddon.Manifest, privKey ed25519.PrivateKey) error {
	if len(privKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid private key size %d", len(privKey))
	}

	// 1. Calculate digest
	digest, err := m.CalculateDigest()
	if err != nil {
		return fmt.Errorf("digest computation: %w", err)
	}
	m.Digest = digest

	// 2. Canonical bytes with Digest populated
	// Note: CanonicalBytes() clears Digest, Signature, and PublicKey so the signed message
	// covers all semantic payload fields deterministically.
	canonical, err := m.CanonicalBytes()
	if err != nil {
		return fmt.Errorf("canonical bytes: %w", err)
	}

	// 3. Sign canonical bytes
	sig := ed25519.Sign(privKey, canonical)
	m.Signature = hex.EncodeToString(sig)

	// 4. Attach public key
	pub := privKey.Public().(ed25519.PublicKey)
	m.PublicKey = hex.EncodeToString(pub)

	return nil
}

// decodeBytes decodes a string that may be hexadecimal or standard base64.
func decodeBytes(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	// Try hex first if valid length
	if h, err := hex.DecodeString(trimmed); err == nil && len(h) > 0 {
		return h, nil
	}
	// Try Base64 Standard
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		return b, nil
	}
	// Try Base64 Raw
	if b, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil {
		return b, nil
	}
	return nil, fmt.Errorf("string is neither valid hex nor base64")
}
