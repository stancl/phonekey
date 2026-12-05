package keyderive

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"testing"
)

// The web app's derivations must produce the same keys; the browser e2e test
// checks web/keys.js against these for the same input.
func TestSeedsAreStable(t *testing.T) {
	prf := bytes.Repeat([]byte{0x42}, 32)
	want := map[string]string{
		"ssh-mldsa44-ed25519": "c4d6a9d45d8a16b5fc6b5c23de8442abc1744d6beb10da504889fe62f6d16b59abee47092a2fab1c652835dc238538b8ab30882c0cb8d23e1caf8cf5789ad34b",
		"ecdsa-sha2-nistp384": "166f7a16bb2675cd6b1cd85533ef021fb567d20e2bfdf8f880221191db055612530e856715c82886b9414aee15ee27d8c2db1736b6e62c6123865d82e3ffd4cba6ec6815b14c0468",
		"ssh-ed25519":         "37df986c47af038c0602b7f9c4418a0f752c9fa52ea4691026f4a1b0e3a73451",
	}
	for _, typ := range Types {
		if got := hex.EncodeToString(typ.Seed(prf)); got != want[typ.Name] {
			t.Errorf("%s seed changed: got %s, want %s (changing it changes every key of this type)", typ.Name, got, want[typ.Name])
		}
	}
	if len(want) != len(Types) {
		t.Errorf("%d types, %d pinned seeds", len(Types), len(want))
	}
}

func TestSigners(t *testing.T) {
	prf := bytes.Repeat([]byte{0x42}, 32)
	for _, typ := range Types {
		s, err := typ.Signer(prf)
		if err != nil {
			t.Fatalf("%s: %v", typ.Name, err)
		}
		if s.PublicKey().Type() != typ.Name {
			t.Errorf("%s signer has a %s key", typ.Name, s.PublicKey().Type())
		}
		sig, err := s.Sign(rand.Reader, []byte("data"))
		if err != nil {
			t.Fatalf("%s: %v", typ.Name, err)
		}
		if sig.Format != typ.Name {
			t.Errorf("%s signature format %s", typ.Name, sig.Format)
		}
		if err := s.PublicKey().Verify([]byte("data"), sig); err != nil {
			t.Errorf("%s: %v", typ.Name, err)
		}
	}
}
