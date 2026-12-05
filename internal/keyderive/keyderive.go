// Package keyderive lists the key types the web app derives from a passkey's
// PRF output, and mirrors each derivation. The browser is the only real user
// of the derivations; the copies here exist for the simulator and for tests
// that pin the JS output. The server uses the list to know which key types it
// accepts and which one a passkey logs in with.
package keyderive

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// DefaultSalt is the PRF salt the web app passes to the passkey. Changing it
// yields independent keys of every type.
//
// TODO: the name is historical. It's the salt for every key type, not just
// ssh-ed25519, but renaming it would change every derived key.
const DefaultSalt = "phonekey/ssh-ed25519/v1"

// Type is one kind of key derived from the PRF output. Each type has its own
// HKDF info string, so its keys are independent of the other types' keys.
// The web app's list (web/keys.js) must match this one.
type Type struct {
	// Name is the SSH key type, which is also the format of its signatures.
	Name string
	// Info is the HKDF info string, fixed for good: changing it changes
	// every key of this type.
	Info     string
	SeedSize int
	signer   func(seed []byte) (ssh.Signer, error)
}

// Types lists the key types, most preferred first. Logging in and approving
// use the first type a passkey has registered.
var Types = []Type{
	{Name: ssh.KeyAlgoMLDSA44Ed25519, Info: "phonekey ssh-mldsa44-ed25519 seed v1", SeedSize: 64, signer: mldsa44Ed25519Signer},
	{Name: ssh.KeyAlgoECDSA384, Info: "phonekey ecdsa-sha2-nistp384 seed v1", SeedSize: 72, signer: p384Signer},
	{Name: ssh.KeyAlgoED25519, Info: "phonekey ssh-ed25519 seed v1", SeedSize: ed25519.SeedSize, signer: ed25519Signer},
}

// Lookup returns the type with the given SSH key type name.
func Lookup(name string) (Type, bool) {
	for _, t := range Types {
		if t.Name == name {
			return t, true
		}
	}
	return Type{}, false
}

// Seed derives this type's seed: HKDF-SHA-256 over the PRF output, with an
// empty salt and the type's info string.
func (t Type) Seed(prf []byte) []byte {
	seed, err := hkdf.Key(sha256.New, prf, nil, t.Info, t.SeedSize)
	if err != nil {
		panic(err) // only fails for absurd lengths
	}
	return seed
}

// Signer derives this type's key for a PRF output.
func (t Type) Signer(prf []byte) (ssh.Signer, error) {
	return t.signer(t.Seed(prf))
}

func ed25519Signer(seed []byte) (ssh.Signer, error) {
	return ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}

// mldsa44Ed25519Signer takes the seed as the composite private key: the
// ML-DSA-44 seed, then the Ed25519 seed.
func mldsa44Ed25519Signer(seed []byte) (ssh.Signer, error) {
	k, err := ssh.NewCompositePrivateKey(ssh.KeyAlgoMLDSA44Ed25519, seed)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(k)
}

// p384Signer mirrors noble-curves' randomSecretKey: the private scalar is the
// big-endian seed mod n-1, plus 1. The 72-byte seed leaves no noticeable bias.
func p384Signer(seed []byte) (ssh.Signer, error) {
	n := elliptic.P384().Params().N
	d := new(big.Int).SetBytes(seed)
	d.Mod(d, new(big.Int).Sub(n, big.NewInt(1))).Add(d, big.NewInt(1))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), d.FillBytes(make([]byte, 48)))
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(k)
}

// AuthorizedKey formats a public key as an authorized_keys line without a
// comment, e.g. "ssh-ed25519 AAAA...".
func AuthorizedKey(k ssh.PublicKey) string {
	b := ssh.MarshalAuthorizedKey(k)
	return string(b[:len(b)-1])
}
