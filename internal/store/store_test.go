package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestAddPasskeyKeys(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.AddKey(ctx, "ssh-ed25519 A", "SHA256:a", "phone", "cred-a")
	st.AddKey(ctx, "ssh-ed25519 B", "SHA256:b", "laptop", "cred-b")

	if err := st.AddPasskeyKeys(ctx, "ssh-ed25519 A", []Key{{PublicKey: "ecdsa-sha2-nistp384 A", Fingerprint: "SHA256:a2"}}); err != nil {
		t.Fatal(err)
	}
	k, err := st.KeyByPublicKey(ctx, "ecdsa-sha2-nistp384 A")
	if err != nil || k.Label != "phone" || k.CredentialID != "cred-a" {
		t.Fatalf("added key: %+v, %v", k, err)
	}

	// Once the passkey is removed, its keys can't vouch for new ones.
	if _, err := st.RemovePasskey(ctx, "SHA256:a"); err != nil {
		t.Fatal(err)
	}
	err = st.AddPasskeyKeys(ctx, "ssh-ed25519 A", []Key{{PublicKey: "ssh-mldsa44-ed25519 A", Fingerprint: "SHA256:a3"}})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("adding to a removed passkey: %v", err)
	}
	if keys, _ := st.Keys(ctx); len(keys) != 1 {
		t.Fatalf("keys: %+v", keys)
	}
}
