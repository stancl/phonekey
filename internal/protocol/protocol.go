// Package protocol holds the JSON types shared by phonekeyd, phonekey-agent
// and the simulator.
package protocol

import (
	"slices"
	"strings"
	"unicode"

	"phonekey/internal/sshwire"
)

// Request statuses.
const (
	StatusPending   = "pending"
	StatusSigned    = "signed"
	StatusDenied    = "denied"
	StatusExpired   = "expired"
	StatusCancelled = "cancelled"
	// StatusApproved ends a dev box enrollment that was approved.
	StatusApproved = "approved"
)

// Context is what the dev box tells the approver about a request. It helps a
// human decide but nothing in it is covered by the signature, so a
// compromised dev box can lie here.
type Context struct {
	Host      string    `json:"host,omitempty"`
	Processes []Process `json:"processes,omitempty"` // peer first, then ancestors
	// Scope identifies the process tree a request came from (e.g. one jj
	// invocation). Grants on the phone are limited to a scope.
	Scope string `json:"scope,omitempty"`
	// Action is a one-line guess at what's happening, e.g. "push to stancl/foo".
	Action      string       `json:"action,omitempty"`
	Remote      string       `json:"remote,omitempty"`
	SessionBind *SessionBind `json:"session_bind,omitempty"`
	// Forwarded is set when the request came over a connection the agent was
	// forwarded on: something on another host is asking, and the process
	// details are only those of the local ssh doing the forwarding.
	Forwarded bool       `json:"forwarded,omitempty"`
	GitObject *GitObject `json:"git_object,omitempty"`
}

type Process struct {
	PID     int      `json:"pid"`
	Command string   `json:"command"`
	Args    []string `json:"args,omitempty"`
}

// SessionBind describes the session-bind@openssh.com binding the agent
// verified for a userauth request.
type SessionBind struct {
	HostKeyFingerprint string   `json:"host_key_fingerprint"`
	HostNames          []string `json:"host_names,omitempty"`
	Forwarding         bool     `json:"forwarding,omitempty"`
}

// GitObject is a commit or tag the agent read from the file ssh-keygen was
// asked to sign, after checking its hash against the SSHSIG blob.
type GitObject struct {
	Type      string `json:"type"`
	Author    string `json:"author,omitempty"`
	Committer string `json:"committer,omitempty"`
	Tagger    string `json:"tagger,omitempty"`
	Tag       string `json:"tag,omitempty"`
	// ChangeID is jj's change id, from the commit's change-id header.
	ChangeID string `json:"change_id,omitempty"`
	Subject  string `json:"subject,omitempty"`
	Body     string `json:"body,omitempty"`
	Parents  int    `json:"parents,omitempty"`
}

// CreateRequest is POSTed by the agent to /api/devbox/requests.
type CreateRequest struct {
	PublicKey  string  `json:"public_key"` // authorized_keys format
	Data       []byte  `json:"data"`
	Context    Context `json:"context"`
	TTLSeconds int     `json:"ttl_seconds,omitempty"`
}

type CreateResponse struct {
	ID        string `json:"id"`
	ExpiresAt int64  `json:"expires_at"`
}

// RequestState is returned by the agent's long-polls, for a signature request
// or for its enrollment.
type RequestState struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	// Signature is the blob of an SSH signature whose format is the key's type.
	Signature []byte `json:"signature,omitempty"`
}

// EnrollRequest is POSTed, without a token, to /api/devbox/enroll by
// `phonekey-agent enroll`. Host and User are what the dev box says about
// itself, shown on the page next to the name.
type EnrollRequest struct {
	Name string `json:"name"`
	Host string `json:"host,omitempty"`
	User string `json:"user,omitempty"`
}

// EnrollResponse hands the dev box its token, which works once the
// enrollment is approved on the page. The page shows the same Code.
type EnrollResponse struct {
	ID        string `json:"id"`
	Token     string `json:"token"`
	Code      string `json:"code"`
	ExpiresAt int64  `json:"expires_at"`
}

// WebEnrollment is a pending dev box enrollment as shown to the page.
type WebEnrollment struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Host string `json:"host,omitempty"`
	User string `json:"user,omitempty"`
	Code string `json:"code"`
	// Replaces is set when a dev box with this name is already registered:
	// approving gives it the new token, and the old one stops working.
	Replaces  bool  `json:"replaces,omitempty"`
	CreatedAt int64 `json:"created_at"`
	ExpiresAt int64 `json:"expires_at"`
}

// WebDevbox is a registered dev box as listed on the page.
type WebDevbox struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	CreatedAt int64  `json:"created_at"`
	// LastSeenAt is the time of its last dev box API call, if any.
	LastSeenAt int64 `json:"last_seen_at,omitempty"`
}

// WebRequest is a pending request as shown to the approval page.
type WebRequest struct {
	ID          string          `json:"id"`
	Devbox      string          `json:"devbox"`
	PublicKey   string          `json:"public_key"`
	Fingerprint string          `json:"fingerprint"`
	Data        []byte          `json:"data"`
	Details     sshwire.Details `json:"details"`
	Context     Context         `json:"context"`
	Summary     string          `json:"summary"`
	Status      string          `json:"status"`
	CreatedAt   int64           `json:"created_at"`
	ExpiresAt   int64           `json:"expires_at"`
}

// CleanLabel drops control characters (which could otherwise reach an
// admin's terminal through `phonekeyd keys`) and collapses whitespace.
func CleanLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// AuthMessage is what each key of a Proof signs: what the proof is for, its
// nonce, and all of its keys (in authorized_keys format, without comments),
// so that it can't be used for anything else or carry keys that didn't sign
// along. The prefix can never begin a userauth payload or an SSHSIG blob, and
// phonekeyd refuses signing requests that are neither.
func AuthMessage(purpose, nonce string, keys []string) []byte {
	return []byte("phonekey-auth-v2\n" + purpose + "\n" + nonce + "\n" + strings.Join(keys, "\n"))
}

// What a Proof is for. Approvals name what they approve.
const (
	PurposeLogin   = "login"
	PurposePair    = "pair"
	PurposeAddKeys = "add keys"
)

// PurposeApprovePairing approves registering the keys with the given
// fingerprints, in any order.
func PurposeApprovePairing(fingerprints []string) string {
	return "approve pairing " + strings.Join(slices.Sorted(slices.Values(fingerprints)), " ")
}

func PurposeRemovePasskey(fingerprint string) string { return "remove passkey " + fingerprint }

func PurposeApproveEnrollment(id string) string { return "approve enrollment " + id }

type NonceResponse struct {
	Nonce string `json:"nonce"`
}

// Proof shows that whoever sends it holds a passkey right now: every key the
// page derives from the passkey signs AuthMessage. Depending on its purpose,
// a Proof
//   - logs in, with the passkey's most preferred registered key;
//   - approves a change to the registered keys or dev boxes, if one of its
//     keys is registered, so a session cookie alone isn't enough;
//   - posted to /api/web/keys, adds its keys that aren't registered yet to
//     the passkey whose keys are.
type Proof struct {
	Nonce string     `json:"nonce"`
	Keys  []KeyProof `json:"keys"`
}

type KeyProof struct {
	PublicKey string `json:"public_key"` // authorized_keys format
	Signature []byte `json:"signature"`  // as in RequestState
}

// PairRequest registers a passkey's keys. It needs either a pairing code, or
// a logged-in session plus an approval from a registered passkey.
type PairRequest struct {
	Code         string `json:"code"`
	Label        string `json:"label"`
	CredentialID string `json:"credential_id"` // base64url
	Proof
	Approval *Proof `json:"approval,omitempty"`
}

// Approved is the body of web API calls that need an approval: removing a
// passkey, adding a dev box.
type Approved struct {
	Approval *Proof `json:"approval"`
}

type SignatureSubmission struct {
	Signature []byte `json:"signature"`
	// Grant is set when the page signed without a fresh Face ID because the
	// request fell inside an open grant.
	Grant bool `json:"grant,omitempty"`
}

type WebKey struct {
	ID           int64  `json:"id"`
	PublicKey    string `json:"public_key"`
	Fingerprint  string `json:"fingerprint"`
	Label        string `json:"label"`
	CredentialID string `json:"credential_id,omitempty"`
	CreatedAt    int64  `json:"created_at"`
	// Logins and Notified count the live web sessions opened with this key
	// and the push subscriptions made from them. Removing its passkey ends
	// both.
	Logins   int `json:"logins"`
	Notified int `json:"notified"`
	// Current marks the key the requesting session logged in with.
	Current bool `json:"current,omitempty"`
}

// WebConfig is what the page needs before it can do anything.
type WebConfig struct {
	RPName          string   `json:"rp_name"`
	Salt            string   `json:"salt"`
	VAPIDPublicKey  string   `json:"vapid_public_key"`
	MaxGrantSeconds int      `json:"max_grant_seconds"`
	LoggedIn        bool     `json:"logged_in"`
	Keys            []WebKey `json:"keys,omitempty"`
}
