package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSessionRoundTrip(t *testing.T) {
	m := NewSessionManager(make([]byte, 32))
	in := Viewer{Subject: "rid:user-1", TenantID: "t1", AgencyID: "a1", PlanTier: "pro", Role: "owner"}
	tok, err := m.Issue(context.Background(), in)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	out, err := m.Verify(context.Background(), tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if out.Subject != in.Subject || out.TenantID != in.TenantID || out.Role != in.Role {
		t.Fatalf("viewer mismatch: %+v", out)
	}
}

func TestSessionRejectsTampering(t *testing.T) {
	m := NewSessionManager(make([]byte, 32))
	tok, err := m.Issue(context.Background(), Viewer{Subject: "u"})
	if err != nil {
		t.Fatal(err)
	}
	bad := tok[:len(tok)-2] + "xx"
	if _, err := m.Verify(context.Background(), bad); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expected unauthenticated, got %v", err)
	}
	other := NewSessionManager(make([]byte, 32))
	other.signingKey[0] = 0xff
	if _, err := other.Verify(context.Background(), tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expected unauthenticated with wrong key, got %v", err)
	}
}

func TestSetupTokenHashAndExpiry(t *testing.T) {
	raw, err := GenerateRawSetupToken()
	if err != nil || len(raw) < 64 {
		t.Fatalf("token: %q err=%v", raw, err)
	}
	if HashSetupToken(raw) == raw || len(HashSetupToken(raw)) != 64 {
		t.Fatal("hash must be 64-char SHA-256 hex")
	}
	if SetupTokenTTL != 10*time.Minute {
		t.Fatalf("TTL = %v", SetupTokenTTL)
	}
}

func TestPKCEChallenge(t *testing.T) {
	v, _ := NewPKCEVerifier()
	c := PKCEChallenge(v)
	if len(c) < 40 || c == v {
		t.Fatalf("bad challenge: %q", c)
	}
}
