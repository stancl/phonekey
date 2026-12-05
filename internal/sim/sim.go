// Package sim is a stand-in for the approval web app: it talks to phonekeyd's
// web API exactly like the page does, with keys derived from a fixed "PRF
// output" instead of a passkey. It's for tests and for exercising the dev box
// side without a phone.
package sim

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"golang.org/x/crypto/ssh"

	"phonekey/internal/keyderive"
	"phonekey/internal/protocol"
)

type Phone struct {
	URL string
	// CredentialID stands in for the passkey's credential id.
	CredentialID string
	// Keys holds a key of every type in keyderive.Types, in the same order.
	// Tests may drop some to act as a page from before their type existed.
	Keys    []ssh.Signer
	HTTP    *http.Client
	session string
}

func New(url string, prf []byte) *Phone {
	id := sha256.Sum256(prf)
	p := &Phone{
		URL:          strings.TrimRight(url, "/"),
		CredentialID: base64.RawURLEncoding.EncodeToString(id[:16]),
		HTTP:         http.DefaultClient,
	}
	for _, t := range keyderive.Types {
		s, err := t.Signer(prf)
		if err != nil {
			panic(err)
		}
		p.Keys = append(p.Keys, s)
	}
	return p
}

// PublicKey returns the phone's most preferred key.
func (p *Phone) PublicKey() string {
	return keyderive.AuthorizedKey(p.Keys[0].PublicKey())
}

// PublicKeyOfType returns the phone's key of the given type, or "".
func (p *Phone) PublicKeyOfType(keyType string) string {
	for _, s := range p.Keys {
		if s.PublicKey().Type() == keyType {
			return keyderive.AuthorizedKey(s.PublicKey())
		}
	}
	return ""
}

// key returns the phone's key with the given authorized_keys line.
func (p *Phone) key(authorized string) ssh.Signer {
	for _, s := range p.Keys {
		if keyderive.AuthorizedKey(s.PublicKey()) == authorized {
			return s
		}
	}
	return nil
}

// Sign signs data with the phone's key with the given authorized_keys line,
// returning the signature as the page sends it.
func (p *Phone) Sign(authorized string, data []byte) ([]byte, error) {
	s := p.key(authorized)
	if s == nil {
		return nil, fmt.Errorf("no key %s", authorized)
	}
	sig, err := s.Sign(rand.Reader, data)
	if err != nil {
		return nil, err
	}
	return sig.Blob, nil
}

// Post sends an authenticated web API request.
func (p *Phone) Post(ctx context.Context, path string, body, out any) error {
	return p.do(ctx, http.MethodPost, path, body, out)
}

// Delete sends an authenticated DELETE to the web API.
func (p *Phone) Delete(ctx context.Context, path string) error {
	return p.do(ctx, http.MethodDelete, path, nil, nil)
}

// Config returns the web config as this phone's session sees it.
func (p *Phone) Config(ctx context.Context) (*protocol.WebConfig, error) {
	var c protocol.WebConfig
	return &c, p.do(ctx, http.MethodGet, "/api/web/config", nil, &c)
}

func (p *Phone) do(ctx context.Context, method, path string, body, out any) error {
	resp, err := p.send(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (p *Phone) send(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.URL+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Origin", p.URL)
	req.Header.Set("Content-Type", "application/json")
	if p.session != "" {
		req.AddCookie(&http.Cookie{Name: "phonekey_session", Value: p.session})
	}
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	for _, c := range resp.Cookies() {
		if c.Name == "phonekey_session" {
			p.session = c.Value
		}
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(msg)))
	}
	return resp, nil
}

// Proof signs a fresh nonce with all of the phone's keys.
func (p *Phone) Proof(ctx context.Context) (*protocol.Proof, error) {
	return p.ProofVia(ctx, p)
}

// ProofVia is Proof with the nonce fetched through via's session, for
// building web API requests by hand in tests.
func (p *Phone) ProofVia(ctx context.Context, via *Phone) (*protocol.Proof, error) {
	var n protocol.NonceResponse
	if err := via.do(ctx, http.MethodPost, "/api/web/nonce", struct{}{}, &n); err != nil {
		return nil, err
	}
	keys, err := p.KeyProofs(n.Nonce)
	if err != nil {
		return nil, err
	}
	return &protocol.Proof{Nonce: n.Nonce, Keys: keys}, nil
}

// KeyProofs signs a nonce with each of the phone's keys.
func (p *Phone) KeyProofs(nonce string) ([]protocol.KeyProof, error) {
	var out []protocol.KeyProof
	for _, s := range p.Keys {
		sig, err := s.Sign(rand.Reader, protocol.AuthMessage(nonce))
		if err != nil {
			return nil, err
		}
		out = append(out, protocol.KeyProof{PublicKey: keyderive.AuthorizedKey(s.PublicKey()), Signature: sig.Blob})
	}
	return out, nil
}

func (p *Phone) Pair(ctx context.Context, code, label string) error {
	proof, err := p.Proof(ctx)
	if err != nil {
		return err
	}
	return p.do(ctx, http.MethodPost, "/api/web/pair", protocol.PairRequest{
		Code: code, Label: label, CredentialID: p.CredentialID, Proof: *proof,
	}, nil)
}

// AddKeys registers the phone's keys that aren't registered yet.
func (p *Phone) AddKeys(ctx context.Context) error {
	proof, err := p.Proof(ctx)
	if err != nil {
		return err
	}
	return p.do(ctx, http.MethodPost, "/api/web/keys", proof, nil)
}

// RemovePasskey removes a registered passkey, given the id of one of its
// keys, approved with this phone's keys.
func (p *Phone) RemovePasskey(ctx context.Context, id int64) error {
	a, err := p.Proof(ctx)
	if err != nil {
		return err
	}
	return p.do(ctx, http.MethodDelete, fmt.Sprintf("/api/web/keys/%d", id), protocol.Approved{Approval: a}, nil)
}

func (p *Phone) Login(ctx context.Context) error {
	proof, err := p.Proof(ctx)
	if err != nil {
		return err
	}
	return p.do(ctx, http.MethodPost, "/api/web/login", proof, nil)
}

func (p *Phone) Pending(ctx context.Context) ([]protocol.WebRequest, error) {
	var out []protocol.WebRequest
	return out, p.do(ctx, http.MethodGet, "/api/web/requests", nil, &out)
}

// Approve signs a request's data, refusing anything that looks like a web
// login message (as the page does).
func (p *Phone) Approve(ctx context.Context, r protocol.WebRequest) error {
	if bytes.HasPrefix(r.Data, []byte("phonekey-auth")) {
		return errors.New("refusing to sign a login message")
	}
	if p.key(r.PublicKey) == nil {
		return fmt.Errorf("request %s is for %s, not a key of this phone", r.ID, r.Fingerprint)
	}
	sig, err := p.Sign(r.PublicKey, r.Data)
	if err != nil {
		return err
	}
	return p.do(ctx, http.MethodPost, "/api/web/requests/"+r.ID+"/signature",
		protocol.SignatureSubmission{Signature: sig}, nil)
}

func (p *Phone) Deny(ctx context.Context, id string) error {
	return p.do(ctx, http.MethodPost, "/api/web/requests/"+id+"/deny", struct{}{}, nil)
}

func (p *Phone) Devboxes(ctx context.Context) ([]protocol.WebDevbox, error) {
	var out []protocol.WebDevbox
	return out, p.do(ctx, http.MethodGet, "/api/web/devboxes", nil, &out)
}

func (p *Phone) Enrollments(ctx context.Context) ([]protocol.WebEnrollment, error) {
	var out []protocol.WebEnrollment
	return out, p.do(ctx, http.MethodGet, "/api/web/enrollments", nil, &out)
}

// ApproveEnrollment registers a dev box, approved with this phone's keys.
func (p *Phone) ApproveEnrollment(ctx context.Context, id string) error {
	a, err := p.Proof(ctx)
	if err != nil {
		return err
	}
	return p.do(ctx, http.MethodPost, "/api/web/enrollments/"+id+"/approve", protocol.Approved{Approval: a}, nil)
}

func (p *Phone) DenyEnrollment(ctx context.Context, id string) error {
	return p.do(ctx, http.MethodPost, "/api/web/enrollments/"+id+"/deny", struct{}{}, nil)
}

// Watch streams the pending list from /api/web/events, calling fn each time
// it changes, until ctx is done or fn returns an error.
func (p *Phone) Watch(ctx context.Context, fn func([]protocol.WebRequest) error) error {
	resp, err := p.send(ctx, http.MethodGet, "/api/web/events", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	var event string
	var data strings.Builder
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		case line == "" && data.Len() > 0:
			if event != "requests" {
				data.Reset()
				continue
			}
			var reqs []protocol.WebRequest
			if err := json.Unmarshal([]byte(data.String()), &reqs); err != nil {
				return err
			}
			data.Reset()
			if err := fn(reqs); err != nil {
				return err
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return sc.Err()
}
