package server_test

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"phonekey/internal/agent"
	"phonekey/internal/keyderive"
	"phonekey/internal/protocol"
	"phonekey/internal/server"
	"phonekey/internal/sim"
	"phonekey/internal/store"
)

type env struct {
	t       *testing.T
	url     string
	store   *store.Store
	phone   *sim.Phone
	backend *agent.Backend
}

func setup(t *testing.T, cfg server.Config) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := server.New(ctx, st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	sweepCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go srv.Sweep(sweepCtx, 100*time.Millisecond)

	token, err := st.AddDevbox(ctx, "devbox")
	if err != nil {
		t.Fatal(err)
	}
	code, err := st.NewPairCode(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	phone := sim.New(ts.URL, []byte("0123456789abcdef0123456789abcdef"))
	if err := phone.Pair(ctx, code, "test phone"); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, url: ts.URL, store: st, phone: phone, backend: &agent.Backend{URL: ts.URL, Token: token}}
}

func sshsigBlob(msg string) []byte {
	h := sha512.Sum512([]byte(msg))
	return append([]byte("SSHSIG"), ssh.Marshal(struct {
		NS, Reserved, Alg string
		Hash              []byte
	}{"git", "", "sha512", h[:]})...)
}

func TestApproveFlow(t *testing.T) {
	e := setup(t, server.Config{})
	ctx := context.Background()
	data := sshsigBlob("tree 123\n\nhello\n")
	created, err := e.backend.Create(ctx, protocol.CreateRequest{
		PublicKey: e.phone.PublicKey(),
		Data:      data,
		Context:   protocol.Context{GitObject: &protocol.GitObject{Type: "commit", Subject: "hello"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	pending, err := e.phone.Pending(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].Summary != "Sign commit: hello" || pending[0].Details.Namespace != "git" {
		t.Fatalf("unexpected pending list: %+v", pending)
	}

	// The long-poll should wake up as soon as the phone signs.
	done := make(chan *protocol.RequestState)
	go func() {
		st, err := e.backend.Wait(ctx, created.ID)
		if err != nil {
			t.Error(err)
		}
		done <- st
	}()
	time.Sleep(100 * time.Millisecond)
	if err := e.phone.Approve(ctx, pending[0]); err != nil {
		t.Fatal(err)
	}
	select {
	case st := <-done:
		pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(e.phone.PublicKey()))
		if st.Status != protocol.StatusSigned || pk.Verify(data, &ssh.Signature{Format: pk.Type(), Blob: st.Signature}) != nil {
			t.Fatalf("bad result %+v", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll didn't return")
	}

	if err := e.phone.Approve(ctx, pending[0]); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("second approval should conflict, got %v", err)
	}
}

func TestBadSignatureRejected(t *testing.T) {
	e := setup(t, server.Config{})
	ctx := context.Background()
	created, err := e.backend.Create(ctx, protocol.CreateRequest{PublicKey: e.phone.PublicKey(), Data: sshsigBlob("x")})
	if err != nil {
		t.Fatal(err)
	}
	req := protocol.WebRequest{ID: created.ID, PublicKey: e.phone.PublicKey(), Data: sshsigBlob("something else")}
	if err := e.phone.Approve(ctx, req); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("want verification failure, got %v", err)
	}
}

func TestDenyCancelExpire(t *testing.T) {
	e := setup(t, server.Config{})
	ctx := context.Background()
	mk := func(ttl int) string {
		c, err := e.backend.Create(ctx, protocol.CreateRequest{PublicKey: e.phone.PublicKey(), Data: sshsigBlob("x"), TTLSeconds: ttl})
		if err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	denied, cancelled, expired := mk(60), mk(60), mk(1)
	if err := e.phone.Deny(ctx, denied); err != nil {
		t.Fatal(err)
	}
	if err := e.backend.Cancel(ctx, cancelled); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{denied: "denied", cancelled: "cancelled", expired: "expired"} {
		wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		st, err := e.backend.Wait(wctx, id)
		cancel()
		if err != nil || st.Status != want {
			t.Fatalf("%s: got %+v, %v; want %s", id, st, err, want)
		}
	}
	if p, _ := e.phone.Pending(ctx); len(p) != 0 {
		t.Fatalf("resolved requests still pending: %+v", p)
	}
}

func TestCreateValidation(t *testing.T) {
	e := setup(t, server.Config{})
	ctx := context.Background()
	other := sim.New(e.url, []byte("another passkey's prf output!!!!"))
	cases := map[string]protocol.CreateRequest{
		"unregistered key": {PublicKey: other.PublicKey(), Data: sshsigBlob("x")},
		"unknown data":     {PublicKey: e.phone.PublicKey(), Data: []byte("phonekey-auth-v2\nlogin\nabc\nssh-ed25519 AAAA")},
		"bad key":          {PublicKey: "ssh-ed25519 nope", Data: sshsigBlob("x")},
	}
	for name, req := range cases {
		if _, err := e.backend.Create(ctx, req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	bad := &agent.Backend{URL: e.url, Token: "pkd_wrong"}
	if _, err := bad.Create(ctx, protocol.CreateRequest{PublicKey: e.phone.PublicKey(), Data: sshsigBlob("x")}); err == nil {
		t.Error("wrong token accepted")
	}
}

func TestWebAuth(t *testing.T) {
	e := setup(t, server.Config{})
	ctx := context.Background()

	// A key that wasn't paired can't log in, and a pairing code works once.
	other := sim.New(e.url, []byte("another passkey's prf output!!!!"))
	if err := other.Login(ctx); err == nil {
		t.Fatal("unpaired key logged in")
	}
	code, _ := e.store.NewPairCode(ctx, time.Minute)
	if err := other.Pair(ctx, code, "second"); err != nil {
		t.Fatal(err)
	}
	third := sim.New(e.url, []byte("a third passkey's prf output!!!!"))
	if err := third.Pair(ctx, code, "third"); err == nil {
		t.Fatal("pairing code reused")
	}

	// Logged in, a new key needs no code but an approval from a registered
	// passkey; the session cookie alone isn't enough.
	if err := other.Login(ctx); err != nil {
		t.Fatal(err)
	}
	newKey := sim.New(e.url, []byte("added while logged in, approved."))
	proof, err := newKey.ProofVia(ctx, other, protocol.PurposePair)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Post(ctx, "/api/web/pair", protocol.PairRequest{
		Label: "unapproved", CredentialID: newKey.CredentialID, Proof: *proof,
	}, nil); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("pairing without approval: %v", err)
	}
	// An approval names the keys it approves: one for newKey's doesn't pair
	// them with one of them swapped for another passkey's.
	fingerprints := func(p *sim.Phone) []string {
		var out []string
		for _, s := range p.Keys {
			out = append(out, ssh.FingerprintSHA256(s.PublicKey()))
		}
		return out
	}
	approval, err := other.Proof(ctx, protocol.PurposeApprovePairing(fingerprints(newKey)))
	if err != nil {
		t.Fatal(err)
	}
	swapped := sim.New(e.url, []byte("added while logged in, approved."))
	swapped.Keys[len(swapped.Keys)-1] = third.Keys[len(third.Keys)-1]
	if proof, err = swapped.ProofVia(ctx, other, protocol.PurposePair); err != nil {
		t.Fatal(err)
	}
	if err := other.Post(ctx, "/api/web/pair", protocol.PairRequest{
		Label: "misapproved", CredentialID: swapped.CredentialID, Proof: *proof, Approval: approval,
	}, nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("pairing keys approved for others: %v", err)
	}
	if proof, err = newKey.ProofVia(ctx, other, protocol.PurposePair); err != nil {
		t.Fatal(err)
	}
	if approval, err = other.Proof(ctx, protocol.PurposeApprovePairing(fingerprints(newKey))); err != nil {
		t.Fatal(err)
	}
	if err := other.Post(ctx, "/api/web/pair", protocol.PairRequest{
		Label: "approved\x1b]0;pwned\x07 key", CredentialID: newKey.CredentialID, Proof: *proof, Approval: approval,
	}, nil); err != nil {
		t.Fatalf("pairing with approval: %v", err)
	}
	k, err := e.store.KeyByPublicKey(ctx, newKey.PublicKey())
	if err != nil || k.Label != "approved ]0;pwned key" {
		t.Fatalf("approved key: %+v, %v", k, err)
	}

	// Cross-site writes are refused.
	req, _ := http.NewRequest(http.MethodPost, e.url+"/api/web/nonce", strings.NewReader("{}"))
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site nonce: %s", resp.Status)
	}
	req, _ = http.NewRequest(http.MethodPost, e.url+"/api/web/nonce", strings.NewReader("{}"))
	req.Header.Set("Origin", "https://evil.example")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign origin nonce: %s", resp.Status)
	}

	// Without a session, the pending list isn't readable.
	resp, _ = http.Get(e.url + "/api/web/requests")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous list: %s", resp.Status)
	}
}

func TestEventsAndPush(t *testing.T) {
	var mu sync.Mutex
	var pushes []*http.Request
	pushSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		pushes = append(pushes, r)
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	defer pushSrv.Close()

	e := setup(t, server.Config{PushClient: pushSrv.Client(), VAPIDSubject: "mailto:you@example.com"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sub, _ := json.Marshal(map[string]any{
		"endpoint": pushSrv.URL + "/push/abc",
		"keys": map[string]string{
			// A valid P-256 point and auth secret, as a browser would send.
			"p256dh": "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM",
			"auth":   "tBHItJI5svbpez7KI4CCXg",
		},
	})
	if err := e.phone.Login(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Post(ctx, "/api/web/push/subscribe", json.RawMessage(sub), nil); err != nil {
		t.Fatal(err)
	}

	got := make(chan []protocol.WebRequest, 10)
	go e.phone.Watch(ctx, func(r []protocol.WebRequest) error {
		got <- r
		return nil
	})
	if first := <-got; len(first) != 0 {
		t.Fatalf("expected empty initial list, got %d", len(first))
	}
	if _, err := e.backend.Create(ctx, protocol.CreateRequest{PublicKey: e.phone.PublicKey(), Data: sshsigBlob("x")}); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-got:
		if len(r) != 1 {
			t.Fatalf("expected one request in stream, got %d", len(r))
		}
	case <-ctx.Done():
		t.Fatal("no event after request creation")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(pushes)
		mu.Unlock()
		if n > 0 {
			mu.Lock()
			p := pushes[0]
			mu.Unlock()
			auth := p.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "vapid t=") || p.Header.Get("Content-Encoding") != "aes128gcm" {
				t.Fatalf("push missing VAPID/encryption headers: %v", p.Header)
			}
			// Apple rejects the push (403 BadJwtToken) unless sub is a
			// single mailto: or https: URL. webpush-go adds "mailto:" itself,
			// which turned a configured mailto: subject into "mailto:mailto:…".
			jwt, _, _ := strings.Cut(strings.TrimPrefix(auth, "vapid t="), ",")
			parts := strings.Split(jwt, ".")
			if len(parts) != 3 {
				t.Fatalf("VAPID token isn't a JWT: %q", jwt)
			}
			payload, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatal(err)
			}
			var claims struct{ Sub string }
			if err := json.Unmarshal(payload, &claims); err != nil {
				t.Fatal(err)
			}
			if claims.Sub != "mailto:you@example.com" {
				t.Fatalf("VAPID sub = %q, want mailto:you@example.com", claims.Sub)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no push sent")
}

func TestPushHoldBack(t *testing.T) {
	var pushes atomic.Int32
	pushSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pushes.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	defer pushSrv.Close()
	e := setup(t, server.Config{PushClient: pushSrv.Client(), MaxGrant: time.Minute, PushHoldBack: 300 * time.Millisecond})
	ctx := context.Background()
	if err := e.phone.Login(ctx); err != nil {
		t.Fatal(err)
	}
	sub, _ := json.Marshal(map[string]any{
		"endpoint": pushSrv.URL + "/push/abc",
		"keys": map[string]string{
			"p256dh": "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM",
			"auth":   "tBHItJI5svbpez7KI4CCXg",
		},
	})
	if err := e.phone.Post(ctx, "/api/web/push/subscribe", json.RawMessage(sub), nil); err != nil {
		t.Fatal(err)
	}
	create := func(scope string) protocol.WebRequest {
		t.Helper()
		c, err := e.backend.Create(ctx, protocol.CreateRequest{PublicKey: e.phone.PublicKey(), Data: sshsigBlob(scope), Context: protocol.Context{Scope: scope}})
		if err != nil {
			t.Fatal(err)
		}
		return protocol.WebRequest{ID: c.ID, PublicKey: e.phone.PublicKey(), Data: sshsigBlob(scope)}
	}
	waitPushes := func(want int32) {
		t.Helper()
		time.Sleep(600 * time.Millisecond)
		if got := pushes.Load(); got != want {
			t.Fatalf("pushes: got %d, want %d", got, want)
		}
	}

	// The first request of a command notifies; the user approves it.
	first := create("jj:1")
	waitPushes(1)
	if err := e.phone.Approve(ctx, first); err != nil {
		t.Fatal(err)
	}
	// The next one from the same command is signed by the grant before its
	// held-back push goes out, so there's no notification for it.
	if err := e.phone.Approve(ctx, create("jj:1")); err != nil {
		t.Fatal(err)
	}
	waitPushes(1)
	// Left unanswered, a held-back request still notifies.
	create("jj:1")
	waitPushes(2)
	// Another command notifies as usual.
	create("git:2")
	waitPushes(3)
}

// Pairing a passkey again logs in with its own key. It once logged in with
// whichever key was inserted last.
func TestPairAgain(t *testing.T) {
	e := setup(t, server.Config{})
	ctx := context.Background()
	code, _ := e.store.NewPairCode(ctx, time.Minute)
	other := sim.New(e.url, []byte("another passkey's prf output!!!!"))
	if err := other.Pair(ctx, code, "second"); err != nil {
		t.Fatal(err)
	}
	// On another device, so that only the new pairing's cookie can count.
	other = sim.New(e.url, []byte("another passkey's prf output!!!!"))
	code, _ = e.store.NewPairCode(ctx, time.Minute)
	if err := other.Pair(ctx, code, "second"); err != nil {
		t.Fatal(err)
	}
	own, err := e.store.KeyByPublicKey(ctx, other.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := other.Config(ctx)
	if err != nil || !cfg.LoggedIn {
		t.Fatalf("not logged in after pairing again: %v", err)
	}
	current := slices.IndexFunc(cfg.Keys, func(k protocol.WebKey) bool { return k.Current })
	if current < 0 || cfg.Keys[current].ID != own.ID {
		t.Fatalf("logged in with keys[%d] of %d, not key %d", current, len(cfg.Keys), own.ID)
	}
}

func TestRemovePasskey(t *testing.T) {
	pushSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer pushSrv.Close()
	e := setup(t, server.Config{PushClient: pushSrv.Client()})
	ctx := context.Background()

	// A second passkey, logged in on another device that also gets
	// notifications, with a request waiting for it.
	code, _ := e.store.NewPairCode(ctx, time.Minute)
	other := sim.New(e.url, []byte("another passkey's prf output!!!!"))
	if err := other.Pair(ctx, code, "accidental"); err != nil {
		t.Fatal(err)
	}
	sub, _ := json.Marshal(map[string]any{
		"endpoint": pushSrv.URL + "/push/other",
		"keys": map[string]string{
			"p256dh": "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM",
			"auth":   "tBHItJI5svbpez7KI4CCXg",
		},
	})
	if err := other.Post(ctx, "/api/web/push/subscribe", json.RawMessage(sub), nil); err != nil {
		t.Fatal(err)
	}
	pending, err := e.backend.Create(ctx, protocol.CreateRequest{PublicKey: other.PublicKey(), Data: sshsigBlob("x")})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.phone.Login(ctx); err != nil {
		t.Fatal(err)
	}
	cfg, err := e.phone.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Each passkey has a key of every type, and logs in with the most
	// preferred one.
	var own, target []protocol.WebKey
	for _, k := range cfg.Keys {
		if k.Label == "accidental" {
			target = append(target, k)
		} else {
			own = append(own, k)
		}
	}
	if len(own) != len(keyderive.Types) || len(target) != len(keyderive.Types) || !own[0].Current {
		t.Fatalf("keys: %+v", cfg.Keys)
	}
	if target[0].Logins != 1 || target[0].Notified != 1 || target[0].Current {
		t.Fatalf("accidental passkey usage: %+v", target[0])
	}

	// The removed key's open event stream must end with its session.
	streamEnded := make(chan error, 1)
	wctx, wcancel := context.WithCancel(ctx)
	defer wcancel()
	go func() { streamEnded <- other.Watch(wctx, func([]protocol.WebRequest) error { return nil }) }()
	time.Sleep(200 * time.Millisecond)

	// A session cookie alone can't remove keys, nor can an approval made for
	// something else. Any one of a passkey's keys names the passkey.
	last := target[len(target)-1]
	path := "/api/web/keys/" + url.PathEscape(last.Fingerprint)
	if err := e.phone.Delete(ctx, path, nil); err == nil {
		t.Fatal("removed a key without a passkey approval")
	}
	for _, purpose := range []string{protocol.PurposeLogin, protocol.PurposeRemovePasskey(own[0].Fingerprint)} {
		a, err := e.phone.Proof(ctx, purpose)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.phone.Delete(ctx, path, protocol.Approved{Approval: a}); err == nil || !strings.Contains(err.Error(), "401") {
			t.Fatalf("removed a key with a proof for %q: %v", purpose, err)
		}
	}
	if err := e.phone.RemovePasskey(ctx, last.Fingerprint); err != nil {
		t.Fatal(err)
	}
	select {
	case <-streamEnded:
	case <-time.After(5 * time.Second):
		t.Fatal("removed key's event stream is still open")
	}
	// Its login ended, its subscription is gone and its request was denied;
	// this session is unaffected.
	if _, err := other.Pending(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("removed key's session still works: %v", err)
	}
	if subs, _ := e.store.PushSubscriptions(ctx); len(subs) != 0 {
		t.Fatalf("removed key's push subscription kept: %+v", subs)
	}
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if st, err := e.backend.Wait(wctx, pending.ID); err != nil || st.Status != protocol.StatusDenied {
		t.Fatalf("pending request for removed key: %+v, %v", st, err)
	}
	if _, err := e.backend.Create(ctx, protocol.CreateRequest{PublicKey: other.PublicKey(), Data: sshsigBlob("x")}); err == nil {
		t.Fatal("removed key still accepted for new requests")
	}
	if _, err := e.phone.Pending(ctx); err != nil {
		t.Fatalf("own session ended: %v", err)
	}

	if keys, _ := e.store.Keys(ctx); len(keys) != len(own) {
		t.Fatalf("keys left: %+v", keys)
	}

	// The last passkey stays.
	cfg, _ = e.phone.Config(ctx)
	if err := e.phone.RemovePasskey(ctx, cfg.Keys[0].Fingerprint); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("removing the last passkey: %v", err)
	}
}

// Row ids are reused, so a page that hasn't caught up with a passkey's
// removal could name its replacement by id. Fingerprints aren't reused.
func TestRemoveStalePasskey(t *testing.T) {
	e := setup(t, server.Config{})
	ctx := context.Background()
	if err := e.phone.Login(ctx); err != nil {
		t.Fatal(err)
	}
	pair := func(prf, label string) *protocol.WebKey {
		code, _ := e.store.NewPairCode(ctx, time.Minute)
		p := sim.New(e.url, []byte(prf))
		if err := p.Pair(ctx, code, label); err != nil {
			t.Fatal(err)
		}
		k, err := e.store.KeyByPublicKey(ctx, p.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	removed := pair("a passkey removed from elsewhere", "removed")
	if err := e.phone.RemovePasskey(ctx, removed.Fingerprint); err != nil {
		t.Fatal(err)
	}
	replacement := pair("its replacement, with the old id", "replacement")
	if replacement.ID != removed.ID {
		t.Fatalf("ids weren't reused (%d, %d); the test needs them to be", removed.ID, replacement.ID)
	}
	for _, ref := range []string{removed.Fingerprint, strconv.FormatInt(removed.ID, 10)} {
		if err := e.phone.RemovePasskey(ctx, ref); err == nil || !strings.Contains(err.Error(), "404") {
			t.Fatalf("removing the removed passkey again by %s: %v", ref, err)
		}
	}
	if _, err := e.store.KeyByPublicKey(ctx, replacement.PublicKey); err != nil {
		t.Fatalf("replacement: %v", err)
	}
}

func TestEnroll(t *testing.T) {
	e := setup(t, server.Config{MaxEnrollments: 10})
	ctx := context.Background()
	enroll := func(name string) (*agent.Backend, *protocol.EnrollResponse) {
		t.Helper()
		b := &agent.Backend{URL: e.url}
		resp, err := b.Enroll(ctx, protocol.EnrollRequest{Name: name, Host: "box.example", User: "you"})
		if err != nil {
			t.Fatal(err)
		}
		b.Token = resp.Token
		return b, resp
	}
	wait := func(b *agent.Backend) string {
		t.Helper()
		wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		st, err := b.WaitEnrollment(wctx)
		if err != nil {
			t.Fatal(err)
		}
		return st.Status
	}

	// A new dev box asks; the page lists it with the code the dev box shows,
	// and its token doesn't work yet.
	box, resp := enroll("laptop")
	if err := e.phone.Login(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := e.phone.Enrollments(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "laptop" || list[0].Code != resp.Code || list[0].Host != "box.example" || list[0].Replaces {
		t.Fatalf("enrollments: %+v", list)
	}
	if _, err := box.Keys(ctx); err == nil {
		t.Fatal("token works before approval")
	}

	// A session alone can't approve it; a passkey approval can.
	if err := e.phone.Post(ctx, "/api/web/enrollments/"+list[0].ID+"/approve", protocol.Approved{}, nil); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("approving without a passkey: %v", err)
	}
	if err := e.phone.ApproveEnrollment(ctx, list[0].ID); err != nil {
		t.Fatal(err)
	}
	if st := wait(box); st != protocol.StatusApproved {
		t.Fatalf("approved enrollment: %s", st)
	}
	if _, err := box.Keys(ctx); err != nil {
		t.Fatalf("approved token: %v", err)
	}
	if err := e.phone.ApproveEnrollment(ctx, list[0].ID); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("approving twice: %v", err)
	}

	// Enrolling under a registered name replaces that dev box's token.
	again, _ := enroll("devbox")
	list, _ = e.phone.Enrollments(ctx)
	if len(list) != 1 || !list[0].Replaces {
		t.Fatalf("re-enrollment: %+v", list)
	}
	if err := e.phone.ApproveEnrollment(ctx, list[0].ID); err != nil {
		t.Fatal(err)
	}
	wait(again)
	if _, err := e.backend.Keys(ctx); err == nil {
		t.Fatal("replaced token still works")
	}
	if _, err := again.Keys(ctx); err != nil {
		t.Fatalf("replacing token: %v", err)
	}
	if ds, _ := e.store.Devboxes(ctx); len(ds) != 2 {
		t.Fatalf("dev boxes: %+v", ds)
	}

	// Denied and withdrawn enrollments leave nothing usable behind.
	denied, _ := enroll("denied")
	withdrawn, _ := enroll("withdrawn")
	list, _ = e.phone.Enrollments(ctx)
	if err := e.phone.DenyEnrollment(ctx, list[0].ID); err != nil {
		t.Fatal(err)
	}
	if st := wait(denied); st != protocol.StatusDenied {
		t.Fatalf("denied enrollment: %s", st)
	}
	if st, err := withdrawn.CancelEnrollment(ctx); err != nil || st.Status != protocol.StatusCancelled {
		t.Fatalf("withdrawing: %+v, %v", st, err)
	}
	if st := wait(withdrawn); st != protocol.StatusCancelled {
		t.Fatalf("withdrawn enrollment: %s", st)
	}
	for _, b := range []*agent.Backend{denied, withdrawn} {
		if _, err := b.Keys(ctx); err == nil {
			t.Fatal("unapproved token works")
		}
	}
	if list, _ := e.phone.Enrollments(ctx); len(list) != 0 {
		t.Fatalf("resolved enrollments still pending: %+v", list)
	}

	// Withdrawing after the approval came in reports the approval, so the dev
	// box can still keep the token.
	late, _ := enroll("late")
	list, _ = e.phone.Enrollments(ctx)
	if err := e.phone.ApproveEnrollment(ctx, list[0].ID); err != nil {
		t.Fatal(err)
	}
	if st, err := late.CancelEnrollment(ctx); err != nil || st.Status != protocol.StatusApproved {
		t.Fatalf("withdrawing after approval: %+v, %v", st, err)
	}

	// Names are hostname-like, so one can't pose as a code on the card.
	for _, name := range []string{"", " ", "laptop, code ABCD-EFGH", "a\u202eb", strings.Repeat("x", 65)} {
		if _, err := (&agent.Backend{URL: e.url}).Enroll(ctx, protocol.EnrollRequest{Name: name}); err == nil {
			t.Errorf("enrolled as %q", name)
		}
	}

	// A web page can't ask: a cross-site POST can't be JSON without a
	// preflight.
	res, err := http.Post(e.url+"/api/devbox/enroll", "text/plain", strings.NewReader(`{"name":"drive-by"}`))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain enrollment: %s", res.Status)
	}
}

func TestEnrollLimit(t *testing.T) {
	e := setup(t, server.Config{MaxEnrollments: 2})
	ctx := context.Background()
	enroll := func() (*agent.Backend, error) {
		b := &agent.Backend{URL: e.url}
		resp, err := b.Enroll(ctx, protocol.EnrollRequest{Name: "spam"})
		if err == nil {
			b.Token = resp.Token
		}
		return b, err
	}
	// Withdrawn enrollments still count, or asking and withdrawing in a
	// loop would send a push each time without ever reaching the cap.
	for range 2 {
		b, err := enroll()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.CancelEnrollment(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := enroll(); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("enrollment past the limit: %v", err)
	}
}

func TestEnrollExpiry(t *testing.T) {
	e := setup(t, server.Config{EnrollTTL: time.Second})
	ctx := context.Background()
	b := &agent.Backend{URL: e.url}
	resp, err := b.Enroll(ctx, protocol.EnrollRequest{Name: "slow"})
	if err != nil {
		t.Fatal(err)
	}
	b.Token = resp.Token
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if st, err := b.WaitEnrollment(wctx); err != nil || st.Status != protocol.StatusExpired {
		t.Fatalf("expired enrollment: %+v, %v", st, err)
	}
	if err := e.phone.Login(ctx); err != nil {
		t.Fatal(err)
	}
	if list, _ := e.phone.Enrollments(ctx); len(list) != 0 {
		t.Fatalf("expired enrollment still listed: %+v", list)
	}
}

func TestRemoveDevbox(t *testing.T) {
	e := setup(t, server.Config{})
	ctx := context.Background()
	if _, err := e.backend.Keys(ctx); err != nil {
		t.Fatal(err)
	}
	created, err := e.backend.Create(ctx, protocol.CreateRequest{PublicKey: e.phone.PublicKey(), Data: sshsigBlob("x")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Login(ctx); err != nil {
		t.Fatal(err)
	}
	boxes, err := e.phone.Devboxes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(boxes) != 1 || boxes[0].Name != "devbox" || boxes[0].LastSeenAt == 0 {
		t.Fatalf("dev boxes: %+v", boxes)
	}

	// Removing it revokes its token and takes its pending request along.
	if err := e.phone.Delete(ctx, fmt.Sprintf("/api/web/devboxes/%d", boxes[0].ID), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.backend.Keys(ctx); err == nil || !strings.Contains(err.Error(), "unknown dev box token") {
		t.Fatalf("removed dev box's token: %v", err)
	}
	if p, _ := e.phone.Pending(ctx); len(p) != 0 {
		t.Fatalf("removed dev box's requests still pending: %+v", p)
	}
	if err := e.backend.Cancel(ctx, created.ID); err == nil {
		t.Fatal("removed dev box can still reach its request")
	}
	if boxes, _ := e.phone.Devboxes(ctx); len(boxes) != 0 {
		t.Fatalf("dev boxes after removal: %+v", boxes)
	}
	if err := e.phone.Delete(ctx, fmt.Sprintf("/api/web/devboxes/%d", boxes[0].ID), nil); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("removing it twice: %v", err)
	}
}

func TestAddKeys(t *testing.T) {
	e := setup(t, server.Config{})
	ctx := context.Background()
	if err := e.phone.Login(ctx); err != nil {
		t.Fatal(err)
	}
	// Keys no registered key vouches for aren't added.
	stranger := sim.New(e.url, []byte("a passkey that was never paired.."))
	proof, err := stranger.ProofVia(ctx, e.phone, protocol.PurposeAddKeys)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Post(ctx, "/api/web/keys", proof, nil); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("adding unvouched keys: %v", err)
	}
	// A passkey whose keys are all registered adds nothing.
	if err := e.phone.AddKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if keys, _ := e.store.Keys(ctx); len(keys) != len(e.phone.Keys) {
		t.Fatalf("keys: %+v", keys)
	}

	// A passkey paired before its most preferred type existed gets a key of
	// that type, under its label and credential id. It then logs in with it.
	old := sim.New(e.url, []byte("paired before the newest type..."))
	all := old.Keys
	old.Keys = all[1:]
	code, _ := e.store.NewPairCode(ctx, time.Minute)
	if err := old.Pair(ctx, code, "old phone"); err != nil {
		t.Fatal(err)
	}
	old.Keys = all
	if err := old.AddKeys(ctx); err != nil {
		t.Fatal(err)
	}
	added, err := e.store.KeyByPublicKey(ctx, old.PublicKey())
	if err != nil || added.Label != "old phone" || added.CredentialID != old.CredentialID {
		t.Fatalf("added key: %+v, %v", added, err)
	}
	if err := old.Login(ctx); err != nil {
		t.Fatal(err)
	}
	cfg, _ := old.Config(ctx)
	for _, k := range cfg.Keys {
		if k.Current != (k.ID == added.ID) {
			t.Fatalf("logged in with %+v, not the added key", k)
		}
	}

	// A registered key's signature vouches only for the keys it signed along
	// with.
	vouched, err := e.phone.Proof(ctx, protocol.PurposeAddKeys)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{keyderive.AuthorizedKey(stranger.Keys[0].PublicKey())}
	for _, k := range vouched.Keys[1:] {
		keys = append(keys, k.PublicKey)
	}
	sig, err := stranger.Sign(keys[0], protocol.AuthMessage(protocol.PurposeAddKeys, vouched.Nonce, keys))
	if err != nil {
		t.Fatal(err)
	}
	vouched.Keys[0] = protocol.KeyProof{PublicKey: keys[0], Signature: sig}
	if err := e.phone.Post(ctx, "/api/web/keys", vouched, nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("adding a key the registered ones didn't sign along with: %v", err)
	}

	// Registered keys of two passkeys can't approve together: whose would the
	// new keys be?
	var n protocol.NonceResponse
	if err := old.Post(ctx, "/api/web/nonce", struct{}{}, &n); err != nil {
		t.Fatal(err)
	}
	keys = []string{keyderive.AuthorizedKey(old.Keys[0].PublicKey()), keyderive.AuthorizedKey(e.phone.Keys[1].PublicKey())}
	message := protocol.AuthMessage(protocol.PurposeAddKeys, n.Nonce, keys)
	mixed := &protocol.Proof{Nonce: n.Nonce}
	for i, p := range []*sim.Phone{old, e.phone} {
		sig, err := p.Sign(keys[i], message)
		if err != nil {
			t.Fatal(err)
		}
		mixed.Keys = append(mixed.Keys, protocol.KeyProof{PublicKey: keys[i], Signature: sig})
	}
	if err := old.Post(ctx, "/api/web/keys", mixed, nil); err == nil || !strings.Contains(err.Error(), "more than one passkey") {
		t.Fatalf("keys of two passkeys: %v", err)
	}
}

// The import map is the page's only inline script; the CSP allows it by hash,
// which has to change with it.
func TestCSPAllowsImportMap(t *testing.T) {
	e := setup(t, server.Config{})
	resp, err := http.Get(e.url + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	page, _ := io.ReadAll(resp.Body)
	m := regexp.MustCompile(`(?s)<script type="importmap">(.*?)</script>`).FindSubmatch(page)
	if m == nil {
		t.Fatal("no import map in the page")
	}
	sum := sha256.Sum256(m[1])
	want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self' "+want+";") {
		t.Fatalf("CSP %q doesn't allow the import map, %s", csp, want)
	}
}
