package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/big"
)

func sha256sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

// verifyJWTSignature verifies RS256 or ES256 signatures against a JWK.
func verifyJWTSignature(alg string, key jwk, signingInput, signature string) error {
	sig, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("%w: bad signature encoding", ErrUnauthenticated)
	}
	switch alg {
	case "RS256":
		nBytes, err := base64.RawURLEncoding.DecodeString(key.N)
		if err != nil {
			return ErrUnauthenticated
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(key.E)
		if err != nil {
			return ErrUnauthenticated
		}
		eInt := new(big.Int).SetBytes(eBytes)
		if !eInt.IsInt64() || eInt.Int64() <= 1 {
			return ErrUnauthenticated
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(eInt.Int64())}
		digest := sha256sum([]byte(signingInput))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig); err != nil {
			return fmt.Errorf("%w: RS256 signature mismatch", ErrUnauthenticated)
		}
		return nil
	case "ES256":
		if key.Crv != "P-256" {
			return fmt.Errorf("%w: unsupported EC curve %q", ErrUnauthenticated, key.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(key.X)
		if err != nil {
			return ErrUnauthenticated
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(key.Y)
		if err != nil {
			return ErrUnauthenticated
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xBytes), Y: new(big.Int).SetBytes(yBytes)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			return ErrUnauthenticated
		}
		digest := sha256sum([]byte(signingInput))
		r, s := new(big.Int).SetBytes(sig[:len(sig)/2]), new(big.Int).SetBytes(sig[len(sig)/2:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return fmt.Errorf("%w: ES256 signature mismatch", ErrUnauthenticated)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported alg %q", ErrUnauthenticated, alg)
	}
}
