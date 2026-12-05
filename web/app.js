// phonekey approval app. The page asks the passkey for a PRF output, derives
// SSH keys from it (one of each type in keys.js), signs what the user
// approves, and forgets the keys (unless a grant keeps them for a few
// seconds).

import { b64url, enc, fromB64, fromB64url, sshsigSign, text } from "./sshsig.js";
import { onWebCryptoFallback, selfTest, useImpl } from "./ed25519.js";
import { KEY_TYPES, deriveKeys } from "./keys.js";

const $ = (id) => document.getElementById(id);

const state = {
  config: null,
  enrollments: [],
  pending: [],
  selected: new Set(),
  highlight: new URLSearchParams(location.search).get("req"),
  impl: null,
  grant: null,
  events: null,
};

// Small DOM helper: never builds HTML from strings, so request content can't
// inject markup.
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v == null) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k in el && typeof v !== "string") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : String(c));
  }
  return el;
}

function show(id, visible) {
  $(id).hidden = !visible;
}

function setError(err) {
  const msg = err ? String(err.message ?? err) : "";
  $("error").textContent = msg;
  show("error", !!msg);
  if (err) console.error(err);
}

function pref(key, fallback) {
  try {
    return localStorage.getItem("phonekey." + key) ?? fallback;
  } catch {
    return fallback;
  }
}

function setPref(key, value) {
  try {
    localStorage.setItem("phonekey." + key, value);
  } catch {}
}

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
  });
  if (!res.ok) {
    let msg = res.statusText;
    try {
      msg = (await res.json()).error || msg;
    } catch {}
    const e = new Error(msg);
    e.status = res.status;
    throw e;
  }
  return res.status === 204 || res.status === 202 ? null : res.json();
}

// Passkey + PRF

// Passkeys are bound to this exact hostname. A parent domain would let any
// site under it (e.g. another machine on the tailnet) use the same passkey.
function rpId() {
  return location.hostname;
}

function salt() {
  return enc.encode(state.config.salt);
}

function random(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

function prfResult(cred) {
  const r = cred.getClientExtensionResults().prf;
  return r?.results?.first ? new Uint8Array(r.results.first) : null;
}

// getPRF asks an existing passkey for its PRF output. allow restricts the
// picker to registered credentials when we know them.
async function getPRF(allow = []) {
  const cred = await navigator.credentials.get({
    publicKey: {
      challenge: random(32),
      rpId: rpId(),
      userVerification: "required",
      allowCredentials: allow.map((id) => ({ type: "public-key", id: fromB64url(id) })),
      extensions: { prf: { eval: { first: salt() } } },
    },
  });
  const prf = prfResult(cred);
  if (!prf) throw new Error("This passkey didn't return a PRF result. The provider may not support the PRF extension.");
  return { prf, credentialId: b64url(new Uint8Array(cred.rawId)) };
}

async function createPRF(label) {
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { id: rpId(), name: state.config.rp_name },
      user: { id: random(16), name: label, displayName: label },
      challenge: random(32),
      pubKeyCredParams: [
        { type: "public-key", alg: -8 },
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
      ],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      extensions: { prf: { eval: { first: salt() } } },
    },
  });
  const credentialId = b64url(new Uint8Array(cred.rawId));
  const ext = cred.getClientExtensionResults().prf;
  if (!ext?.enabled && !ext?.results) {
    throw new Error("The passkey was created but the provider doesn't support the PRF extension.");
  }
  // Some providers only evaluate PRF on get(); that costs a second prompt.
  const prf = prfResult(cred);
  if (prf) return { prf, credentialId };
  return getPRF([credentialId]);
}

// unlock asks a registered passkey (or one of those in allow) for its PRF
// output and derives its keys.
async function unlock(allow = passkeys().map((p) => p.credentialId).filter(Boolean)) {
  const { prf } = await getPRF(allow);
  return deriveKeys(prf);
}

// proof signs a fresh nonce with all of a keyring's keys, for one purpose
// (protocol.go has the list). The server logs in with it, takes it as
// approval, or registers keys from it. Each key signs the purpose, the nonce
// and all of the keys, so the proof is good for nothing else.
async function proof(keyring, purpose) {
  const { nonce } = await api("POST", "/api/web/nonce", {});
  const authorized = keyring.keys.map((k) => k.authorized);
  const message = enc.encode(["phonekey-auth-v2", purpose, nonce, ...authorized].join("\n"));
  const keys = [];
  for (const k of keyring.keys) keys.push({ public_key: k.authorized, signature: btoaBytes(await k.sign(message)) });
  return { nonce, keys };
}

// approval proves, with one Face ID, that a registered passkey is at hand,
// which the server requires for changing the passkeys or dev boxes.
async function approval(purpose) {
  const keyring = await unlock();
  try {
    return await proof(keyring, purpose);
  } finally {
    keyring.wipe();
  }
}

function btoaBytes(bytes) {
  let s = "";
  for (const c of bytes) s += String.fromCharCode(c);
  return btoa(s);
}

// Flows

async function pair(create) {
  const code = $("pair-code").value.trim();
  const label = $("pair-label").value.trim() || "passkey";
  if (!code && !state.config.logged_in) throw new Error("Enter the pairing code from `phonekeyd pair-code`.");
  const { prf, credentialId } = create ? await createPRF(label) : await getPRF();
  const keyring = await deriveKeys(prf);
  try {
    // Without a code, a passkey that's already registered approves the new
    // one's keys.
    const fingerprints = keyring.keys.map((k) => k.fingerprint).sort();
    const approved = code ? null : await approval(`approve pairing ${fingerprints.join(" ")}`);
    await api("POST", "/api/web/pair", { code, label, credential_id: credentialId, approval: approved, ...(await proof(keyring, "pair")) });
  } finally {
    keyring.wipe();
  }
  await loadConfig();
  render();
  const paired = passkeys().find((p) => p.credentialId === credentialId);
  $("paired-keys").replaceChildren(...(paired ? keyLines(paired) : []));
  show("pair", false);
  show("paired-key", true);
}

async function login() {
  const keyring = await unlock();
  try {
    await api("POST", "/api/web/login", await proof(keyring, "login"));
  } finally {
    keyring.wipe();
  }
  await loadConfig();
  render();
}

// addKeys registers the keys of a passkey's missing types, approved by its
// registered ones in the same Face ID.
async function addKeys(p) {
  const keyring = await unlock([p.credentialId]);
  try {
    await api("POST", "/api/web/keys", await proof(keyring, "add keys"));
  } finally {
    keyring.wipe();
  }
  await loadConfig();
  render();
}

function signable(req, keyring) {
  if (!keyring.find(req.public_key)) return `This request is for ${req.fingerprint}, which the passkey you used doesn't derive.`;
  const data = fromB64(req.data);
  if (text(data.slice(0, 13)) === "phonekey-auth") return "Refusing to sign a login message.";
  if (req.details.kind !== "userauth" && req.details.kind !== "sshsig") return "Refusing to sign unrecognized data.";
  return null;
}

async function signRequest(req, keyring, grant = false) {
  const problem = signable(req, keyring);
  if (problem) throw new Error(problem);
  const sig = await keyring.find(req.public_key).sign(fromB64(req.data));
  await api("POST", `/api/web/requests/${req.id}/signature`, { signature: btoaBytes(sig), grant });
}

// approve signs the selected requests. With withGrant it then keeps the keys
// for the rest of the commands they came from.
async function approve(withGrant) {
  const reqs = state.pending.filter((r) => state.selected.has(r.id));
  if (!reqs.length) return;
  const keyring = await unlock();
  let granted = false;
  const errors = [];
  try {
    for (const r of reqs) {
      try {
        await signRequest(r, keyring);
        state.selected.delete(r.id);
      } catch (e) {
        errors.push(`${r.summary}: ${e.message}`);
      }
    }
    // No grant if the user has already switched away: nobody would see it.
    const covered = reqs.filter(grantable);
    if (withGrant && covered.length && !errors.length && !document.hidden) {
      startGrant(keyring, covered, grantSeconds(), reqs.map((r) => r.id));
      granted = true;
    }
  } finally {
    if (!granted) keyring.wipe();
  }
  if (errors.length) throw new Error(errors.join("\n"));
}

async function approveEnrollment(e) {
  await api("POST", `/api/web/enrollments/${e.id}/approve`, { approval: await approval(`approve enrollment ${e.id}`) });
}

async function denyEnrollment(e) {
  await api("POST", `/api/web/enrollments/${e.id}/deny`, {});
}

async function deny() {
  const ids = [...state.selected];
  for (const id of ids) {
    await api("POST", `/api/web/requests/${id}/deny`, {});
    state.selected.delete(id);
  }
}

// Grants: after "Approve + rest of <command>", keep the keys in memory briefly
// and sign further requests from the same command (the same process tree on
// the dev box) as they arrive. Ends on timeout, when the page is hidden, or
// when the user taps End.

function grantSeconds() {
  const max = state.config?.max_grant_seconds ?? 0;
  return Math.min(Number(pref("grant", "30")) || 30, max);
}

// scopeProcess is the outermost git/jj/ssh process of a request's scope.
function scopeProcess(r) {
  const pid = Number((r.context.scope || "").split(":")[0]);
  return (r.context.processes || []).find((p) => p.pid === pid);
}

// grantable reports whether more requests could follow from the same
// command. An ssh or ssh-keygen started on its own signs once and exits.
function grantable(r) {
  if (!r.context.scope || r.context.forwarded || !state.config.max_grant_seconds) return false;
  const top = scopeProcess(r);
  return !top || (top.command !== "ssh" && top.command !== "ssh-keygen");
}

function commandLabel(r) {
  return r.context.action || scopeProcess(r)?.command || "this command";
}

function shorten(s, n) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

// grantScope ties a grant to one dev box and one command on it.
function grantScope(r) {
  return `${r.devbox}\n${r.context.scope}`;
}

// done lists requests already signed, which the pending list may still show
// until the next event arrives.
function startGrant(keyring, reqs, seconds, done) {
  endGrant();
  const g = {
    keyring,
    inflight: 0,
    scopes: new Set(reqs.map(grantScope)),
    labels: [...new Set(reqs.map(commandLabel))],
    until: Date.now() + seconds * 1000,
    signed: [],
    busy: new Set(done),
  };
  g.timer = setInterval(() => (Date.now() >= g.until ? endGrant() : renderGrant()), 500);
  state.grant = g;
  renderGrant();
  runGrant();
}

// endGrant stops the grant; the keys are wiped as soon as no signature that
// was already under way still needs them.
function endGrant() {
  const g = state.grant;
  if (!g) return;
  clearInterval(g.timer);
  g.ended = true;
  if (!g.inflight) g.keyring.wipe();
  state.grant = null;
  renderGrant();
}

async function runGrant() {
  const g = state.grant;
  if (!g) return;
  for (const r of state.pending) {
    if (document.hidden) return endGrant();
    if (state.grant !== g || Date.now() >= g.until) return;
    if (r.context.forwarded || !g.scopes.has(grantScope(r)) || g.busy.has(r.id) || signable(r, g.keyring)) continue;
    g.busy.add(r.id);
    g.inflight++;
    try {
      await signRequest(r, g.keyring, true);
      g.signed.push(r.summary);
      renderGrant();
    } catch (e) {
      setError(e);
    } finally {
      g.inflight--;
      if (g.ended && !g.inflight) g.keyring.wipe();
    }
  }
}

function renderGrant() {
  const g = state.grant;
  show("grant", !!g);
  if (!g) return;
  const left = Math.max(0, Math.ceil((g.until - Date.now()) / 1000));
  $("grant-title").textContent = `Auto-approving more from: ${g.labels.join(", ")}`;
  $("grant-info").textContent = `${left}s left`;
  const list = $("grant-signed");
  if (list.childElementCount !== g.signed.length) {
    list.replaceChildren(...g.signed.map((s) => h("li", {}, "✓ " + s)));
  }
}

// Live updates

function connectEvents() {
  if (state.events) state.events.close();
  const es = new EventSource("/api/web/events");
  state.events = es;
  es.addEventListener("enrollments", (ev) => {
    state.enrollments = JSON.parse(ev.data);
    renderEnrollments();
    if ($("devboxes-details").open) renderDevboxes().catch(setError);
  });
  es.addEventListener("requests", (ev) => {
    $("conn").textContent = "live";
    state.pending = JSON.parse(ev.data);
    const ids = new Set(state.pending.map((r) => r.id));
    for (const id of state.selected) if (!ids.has(id)) state.selected.delete(id);
    // Preselect arrivals only when nothing else was pending, so a request
    // that shows up while the user is about to approve another one isn't
    // swept into the same approval.
    // Preselect the request whose notification was tapped, or a request that
    // arrived alone into an empty list. Never several at once.
    const fresh = state.pending.filter((r) => !state.seen?.has(r.id));
    const tapped = fresh.find((r) => r.id === state.highlight);
    if (tapped) state.selected.add(tapped.id);
    else if (!state.seen?.size && fresh.length === 1) state.selected.add(fresh[0].id);
    state.seen = ids;
    renderRequests();
    runGrant();
    if ($("history-details").open) renderHistory().catch(setError);
    closeNotifications(new Set([...ids, ...state.enrollments.map((e) => e.id)]));
  });
  es.onerror = () => {
    $("conn").textContent = "reconnecting…";
    // The browser retries dropped connections itself, but gives up for good
    // after an HTTP error, such as a proxy's 502 while phonekeyd restarts.
    if (es.readyState === EventSource.CLOSED) reconnectLater(es);
  };
}

function reconnectLater(es) {
  setTimeout(async () => {
    if (state.events !== es) return;
    try {
      await loadConfig();
    } catch {
      return reconnectLater(es);
    }
    state.events = null;
    render(); // reconnects if still logged in, shows pairing otherwise
  }, 3000);
}

async function closeNotifications(live) {
  const reg = await navigator.serviceWorker?.getRegistration();
  if (!reg) return;
  for (const n of await reg.getNotifications()) {
    if (n.tag && !live.has(n.tag)) n.close();
  }
}

// Push

// forThisServer reports whether a push subscription was made with this
// backend's VAPID key. One made for an earlier backend under the same hostname
// can't receive its pushes.
function forThisServer(sub) {
  const key = sub.options.applicationServerKey;
  return key !== null && b64url(new Uint8Array(key)) === b64url(fromB64url(state.config.vapid_public_key));
}

async function enablePush() {
  if (!("serviceWorker" in navigator) || !("PushManager" in window)) {
    throw new Error("Push isn't available here. On iOS, add phonekey to the Home Screen and open it from there.");
  }
  const perm = await Notification.requestPermission();
  if (perm !== "granted") throw new Error(`Notification permission: ${perm}`);
  const reg = await navigator.serviceWorker.ready;
  let sub = await reg.pushManager.getSubscription();
  if (sub && !forThisServer(sub)) {
    await sub.unsubscribe();
    sub = null;
  }
  if (!sub) {
    sub = await reg.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: fromB64url(state.config.vapid_public_key),
    });
  }
  await api("POST", "/api/web/push/subscribe", sub.toJSON());
  await renderPushState();
}

// claimPushSubscription records this device's existing push subscription
// under the current login, so a device that switched passkeys keeps its
// notifications when the old key is removed. It never asks for permission or
// creates a subscription.
async function claimPushSubscription() {
  if (!("serviceWorker" in navigator) || typeof Notification === "undefined" || Notification.permission !== "granted") return;
  const sub = await (await navigator.serviceWorker.getRegistration())?.pushManager.getSubscription();
  if (sub && forThisServer(sub)) await api("POST", "/api/web/push/subscribe", sub.toJSON());
}

async function renderPushState() {
  let s = "Not supported in this context.";
  if ("serviceWorker" in navigator && "PushManager" in window) {
    const reg = await navigator.serviceWorker.getRegistration();
    const sub = await reg?.pushManager.getSubscription();
    const subscribed = !sub ? "Not subscribed on this device."
      : forThisServer(sub) ? "Subscribed on this device."
      : "Subscribed for a previous server; enable notifications again.";
    s = `Permission: ${Notification.permission}. ${subscribed}`;
  }
  $("push-state").textContent = s;
}

// Rendering

function kv(pairs) {
  const items = pairs.filter(([, v]) => v !== undefined && v !== null && v !== "" && !(Array.isArray(v) && !v.length));
  if (!items.length) return null;
  return h("dl", { class: "kv" }, items.map(([k, v]) => [h("dt", {}, k), h("dd", {}, Array.isArray(v) ? v.join(", ") : v)]));
}

function keyLabel(fp) {
  const k = (state.config.keys || []).find((k) => k.fingerprint === fp);
  return k ? `${k.label} (${keyType(k)} ${fp})` : fp;
}

function renderDetails(r) {
  const d = r.details;
  if (d.kind === "userauth") {
    return kv([
      ["Type", "SSH login"],
      ["User", d.user],
      ["Service", d.service],
      ["Method", d.method],
      ["Server key", d.host_key_fingerprint],
      ["Key", keyLabel(r.fingerprint)],
    ]);
  }
  if (d.kind === "sshsig") {
    return kv([
      ["Type", "File signature (SSHSIG)"],
      ["Namespace", d.namespace],
      ["Hash", `${d.hash_algorithm}:${d.hash.slice(0, 16)}…`],
      ["Key", keyLabel(r.fingerprint)],
    ]);
  }
  return kv([["Type", `unrecognized, ${d.length} bytes`]]);
}

function renderContext(c) {
  const sb = c.session_bind;
  const g = c.git_object;
  const chain = (c.processes || []).map((p) => p.command).join(" ← ");
  const parts = [
    kv([
      ["Dev box", c.host],
      ["Action", c.action],
      ["Remote", c.remote],
      ["Server", sb && (sb.host_names?.length ? sb.host_names : "unknown host")],
      ["Server key", sb?.host_key_fingerprint],
      ["Forwarded", c.forwarded || sb?.forwarding ? "yes: asked through a forwarded agent, from another host" : null],
      ["Processes", chain],
    ]),
  ];
  if (g) {
    parts.push(
      kv([
        [g.type === "tag" ? "Tag" : "Commit", g.subject],
        ["Change", g.change_id],
        ["Tag name", g.tag],
        ["Author", g.author],
        ["Committer", g.committer !== g.author ? g.committer : null],
        ["Tagger", g.tagger],
        ["Parents", g.parents > 1 ? String(g.parents) : null],
      ]),
    );
    if (g.body) parts.push(h("pre", { class: "commit-body" }, g.body));
  }
  return h("div", { class: "unverified" }, h("div", { class: "block-label" }, "Dev box says (not verified)"), parts);
}

// renderEnrollments shows dev boxes asking to be registered. The code is what
// `phonekey-agent enroll` printed on the dev box: it's what ties a card to the
// machine in front of you rather than to anyone else on the network.
function renderEnrollments() {
  const now = Date.now() / 1000;
  $("enrollment-list").replaceChildren(
    ...state.enrollments.map((e) => {
      const left = Math.max(0, Math.round(e.expires_at - now));
      return h(
        "li",
        { class: "card" + (e.id === state.highlight ? " highlight" : "") },
        h("div", { class: "card-title" }, e.replaces ? "Replace a dev box" : "Add a dev box"),
        h("div", { class: "card-meta", "data-expires": e.expires_at }, `${e.name} · ${left}s left`),
        h("div", { class: "enroll-code" }, e.code),
        e.replaces &&
          h(
            "p",
            { class: "warning" },
            `A dev box named ${e.name} is already registered. Approving cuts it off: its token stops working, and this one takes its place, with its requests showing as ${e.name}.`,
          ),
        h("p", { class: "muted" }, "Approve only if phonekey-agent enroll shows this code on the dev box. It can then ask for signatures, which you approve here as usual."),
        kv([["Name", e.name]]),
        (e.host || e.user) &&
          h("div", { class: "unverified" }, h("div", { class: "block-label" }, "Dev box says (not verified)"), kv([["Host", e.host], ["User", e.user]])),
        h(
          "div",
          { class: "row card-actions" },
          h("button", { onclick: () => approveEnrollment(e).catch(setError) }, e.replaces ? "Replace" : "Approve"),
          h("button", { class: "danger", onclick: () => denyEnrollment(e).catch(setError) }, "Deny"),
        ),
      );
    }),
  );
  renderEmpty();
}

function renderEmpty() {
  show("empty", !state.pending.length && !state.enrollments.length);
}

function renderRequests() {
  const list = $("request-list");
  list.replaceChildren();
  const now = Date.now() / 1000;
  for (const r of state.pending) {
    const left = Math.max(0, Math.round(r.expires_at - now));
    const checkbox = h("input", {
      type: "checkbox",
      checked: state.selected.has(r.id),
      "aria-label": "Select",
      onchange: (e) => {
        e.target.checked ? state.selected.add(r.id) : state.selected.delete(r.id);
        renderActions();
      },
    });
    list.append(
      h(
        "li",
        { class: "card" + (r.id === state.highlight ? " highlight" : "") },
        h(
          "div",
          { class: "card-head" },
          checkbox,
          h("div", {}, h("div", { class: "card-title" }, r.summary), h("div", { class: "card-meta", "data-expires": r.expires_at }, `${r.devbox} · ${left}s left`)),
        ),
        h("div", { class: "block-label" }, "Signed data"),
        renderDetails(r),
        renderContext(r.context),
      ),
    );
  }
  renderEmpty();
  renderActions();
}

function renderActions() {
  const selected = state.pending.filter((r) => state.selected.has(r.id));
  const n = selected.length;
  show("actions", state.pending.length > 0);
  const labels = [...new Set(selected.filter(grantable).map(commandLabel))];
  show("approve-grant", labels.length > 0);
  $("approve-grant").textContent =
    labels.length === 1 ? `Approve + rest of “${shorten(labels[0], 48)}”` : "Approve + rest of these commands";
  $("approve").textContent = n > 1 ? `Approve ${n}` : "Approve";
  $("deny").textContent = n > 1 ? `Deny ${n}` : "Deny";
  $("approve").disabled = $("deny").disabled = n === 0;
}

function tickCountdowns() {
  const now = Date.now() / 1000;
  for (const el of document.querySelectorAll("[data-expires]")) {
    const left = Math.max(0, Math.round(Number(el.dataset.expires) - now));
    el.textContent = el.textContent.replace(/\d+s left$/, `${left}s left`);
  }
}

function keyType(k) {
  return k.public_key.split(" ")[0];
}

// passkeys groups the registered keys by the passkey they're derived from,
// each passkey's keys in KEY_TYPES order.
function passkeys() {
  const groups = new Map();
  for (const k of state.config.keys || []) {
    const id = k.credential_id || `key ${k.id}`;
    if (!groups.has(id)) groups.set(id, { credentialId: k.credential_id, label: k.label, keys: [] });
    groups.get(id).keys.push(k);
  }
  const rank = (k) => KEY_TYPES.findIndex((t) => t.name === keyType(k));
  return [...groups.values()].map((p) => {
    p.keys.sort((a, b) => rank(a) - rank(b));
    p.current = p.keys.some((k) => k.current);
    p.logins = p.keys.reduce((n, k) => n + k.logins, 0);
    p.notified = p.keys.reduce((n, k) => n + k.notified, 0);
    p.missing = KEY_TYPES.map((t) => t.name).filter((name) => !p.keys.some((k) => keyType(k) === name));
    return p;
  });
}

// keyLines lists a passkey's keys, each with a button that copies the line
// phonekey-agent lists it with.
function keyLines(p) {
  return p.keys.map((k) => {
    const line = `${k.public_key} phonekey ${k.label.replace(/\s+/g, "_")}`;
    return h(
      "li",
      { class: "key-row" },
      h("div", {}, h("code", {}, keyType(k)), h("div", { class: "card-meta" }, k.fingerprint)),
      h("button", { class: "secondary small", onclick: () => navigator.clipboard.writeText(line).catch(setError) }, "Copy"),
    );
  });
}

function renderKeys() {
  const all = passkeys();
  $("keys").replaceChildren(
    ...all.map((p) => {
      const usage = [
        p.current ? "logged in on this device" : null,
        `${p.logins} login${p.logins === 1 ? "" : "s"}`,
        `${p.notified} with notifications`,
      ];
      return h(
        "li",
        {},
        h(
          "div",
          { class: "key-row" },
          h("div", {}, h("strong", {}, p.label), h("div", { class: "card-meta" }, usage.filter(Boolean).join(" · "))),
          all.length > 1 && h("button", { class: "danger small", onclick: () => removePasskey(p).catch(setError) }, "Remove"),
        ),
        h("ul", { class: "plain keys" }, keyLines(p)),
        p.missing.length > 0 &&
          h("button", { class: "secondary small", onclick: () => addKeys(p).catch(setError) }, `Add ${p.missing.join(", ")}`),
      );
    }),
  );
}

// removePasskey revokes a passkey's keys after spelling out what that ends:
// every login opened with them (and those devices' notifications) and their
// pending requests.
async function removePasskey(p) {
  const lines = [`Remove "${p.label}" and its ${p.keys.length === 1 ? "key" : `${p.keys.length} keys`}?`, ""];
  lines.push("It can no longer log in here, and its pending requests are denied.");
  if (p.logins) {
    lines.push(
      `${p.logins} device${p.logins === 1 ? "" : "s"} logged in with it will be logged out` +
        (p.notified ? ` and stop getting notifications (${p.notified}).` : "."),
    );
  }
  if (p.current) lines.push("That includes this device: log in with another passkey afterwards.");
  lines.push("", "The passkey itself stays in your password manager, and its keys on GitHub if you added them there.");
  lines.push("", "You'll confirm with a passkey.");
  if (!confirm(lines.join("\n"))) return;
  const fingerprint = p.keys[0].fingerprint;
  await api("DELETE", `/api/web/keys/${encodeURIComponent(fingerprint)}`, { approval: await approval(`remove passkey ${fingerprint}`) });
  await loadConfig();
  if (!state.config.logged_in) {
    state.events?.close();
    state.events = null;
  }
  render();
}

async function renderDevboxes() {
  if (!state.config.logged_in) return;
  const boxes = await api("GET", "/api/web/devboxes");
  $("enroll-command").textContent = `phonekey-agent enroll --backend ${location.origin}`;
  const items = boxes.map((d) => {
    const seen = d.last_seen_at ? `last seen ${new Date(d.last_seen_at * 1000).toLocaleString()}` : "never seen";
    return h(
      "li",
      { class: "key-row" },
      h(
        "div",
        {},
        h("strong", {}, d.name),
        h("div", { class: "card-meta" }, `added ${new Date(d.created_at * 1000).toLocaleDateString()} · ${seen}`),
      ),
      h("button", { class: "danger small", onclick: () => removeDevbox(d).catch(setError) }, "Remove"),
    );
  });
  $("devboxes").replaceChildren(...(items.length ? items : [h("li", { class: "muted" }, "None yet.")]));
}

// removeDevbox revokes a dev box's token. Its requests are stored with it, so
// they go too.
async function removeDevbox(d) {
  const lines = [`Remove the dev box "${d.name}"?`, ""];
  lines.push("Its token stops working, so it can't ask for signatures any more. Its pending requests and its entries in Recent go with it.");
  lines.push("", "To use it again, delete its token file and enroll it again.");
  if (!confirm(lines.join("\n"))) return;
  await api("DELETE", `/api/web/devboxes/${d.id}`);
  await renderDevboxes();
}

function renderGrantOptions() {
  const sel = $("grant-seconds");
  const max = state.config.max_grant_seconds;
  const opts = [15, 30, 60, 120].filter((s) => s <= max);
  sel.replaceChildren(...opts.map((s) => h("option", { value: String(s) }, `${s} seconds`)));
  sel.value = String(grantSeconds());
  sel.disabled = max === 0;
}

const STATUS = { signed: "✓ signed", denied: "✗ denied", expired: "expired", cancelled: "cancelled" };

function historyItem(r, open) {
  let status = STATUS[r.status] || r.status;
  if (r.status === "signed") status += r.via_grant ? " · grant" : " · you";
  // Login summaries already name the server and the git action.
  const command = r.details.kind === "userauth" ? null : r.context.action;
  const when = new Date(r.created_at * 1000).toLocaleString();
  const change = r.context.git_object?.change_id;
  return h(
    "li",
    { "data-id": r.id },
    h("span", { class: "st st-" + r.status }, status),
    r.summary,
    h("div", { class: "card-meta" }, [change && change.slice(0, 12), command, r.devbox, when].filter(Boolean).join(" · ")),
    h("details", { open: open.has(r.id) }, h("summary", {}, "details"), renderDetails(r), renderContext(r.context)),
  );
}

async function renderHistory() {
  if (!state.config.logged_in) return;
  const items = await api("GET", "/api/web/history");
  // Keep expanded entries expanded across live refreshes.
  const open = new Set([...$("history").querySelectorAll("li:has(> details[open])")].map((li) => li.dataset.id));
  $("history").replaceChildren(...items.map((r) => historyItem(r, open)));
}

function render() {
  const c = state.config;
  const loggedIn = c.logged_in;
  const current = passkeys().find((p) => p.current);
  $("status").textContent = loggedIn ? `logged in with ${current?.label ?? "a passkey"}` : "not logged in";
  show("pair", !loggedIn);
  show("requests", loggedIn);
  show("setup", loggedIn);
  show("devboxes-section", loggedIn);
  show("history-section", loggedIn);
  $("pair-label").placeholder = /iPhone|iPad/.test(navigator.userAgent) ? "iPhone (iCloud Keychain)" : "passkey";
  if (loggedIn) {
    renderKeys();
    renderGrantOptions();
    renderPushState();
    if (!state.events) {
      connectEvents();
      claimPushSubscription().catch((e) => console.warn("push subscription", e));
    }
  }
}

async function renderEnv() {
  const caps = (await PublicKeyCredential?.getClientCapabilities?.().catch(() => null)) || {};
  const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
  const [wc, nb] = await Promise.all([selfTest("webcrypto"), selfTest("noble")]);
  const fmt = (t) => (t.ok ? "passes RFC 8032 vectors" : `fails: ${t.error}`);
  $("env").replaceChildren(
    ...[
      ["Origin", location.origin],
      ["RP ID", rpId()],
      ["PRF salt", state.config.salt],
      ["Key types", KEY_TYPES.map((t) => t.name).join(", ")],
      ["Home-screen app", standalone ? "yes" : "no"],
      ["PRF capability", caps["extension:prf"] === undefined ? "not reported" : String(caps["extension:prf"])],
      ["WebCrypto Ed25519", fmt(wc)],
      ["noble-ed25519", fmt(nb)],
      ["Ed25519 in use", state.impl.name],
      ["User agent", navigator.userAgent],
    ].flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]),
  );
}

async function diagDerive() {
  const { prf } = await getPRF();
  const start = performance.now();
  const keyring = await deriveKeys(prf);
  const ms = Math.round(performance.now() - start);
  keyring.wipe();
  const out = $("diag-out");
  out.textContent = [...keyring.keys.map((k) => `${k.authorized}\n${k.fingerprint}`), `derived in ${ms} ms`].join("\n\n");
  out.hidden = false;
}

// diagSign signs a test message with each key and prints a script that
// checks the signatures with OpenSSH.
async function diagSign() {
  const { prf } = await getPRF();
  const keyring = await deriveKeys(prf);
  const message = `phonekey test ${new Date().toISOString()}`;
  const lines = ["# Verify on any machine with OpenSSH:", "cat > allowed_signers <<'EOF'"];
  lines.push(...keyring.keys.map((k) => `phonekey ${k.authorized}`), "EOF");
  const times = [];
  try {
    for (const k of keyring.keys) {
      const start = performance.now();
      const armored = await sshsigSign(k, enc.encode(message), "phonekey-test");
      times.push(`# ${k.type}: signed in ${Math.round(performance.now() - start)} ms`);
      lines.push(
        `cat > ${k.type}.sig <<'EOF'`,
        armored.trimEnd(),
        "EOF",
        `printf '%s' '${message}' | ssh-keygen -Y verify -f allowed_signers -I phonekey -n phonekey-test -s ${k.type}.sig`,
      );
    }
  } finally {
    keyring.wipe();
  }
  lines.push("", ...times, `# Ed25519 implementation: ${keyring.keys.find((k) => k.type === "ssh-ed25519").impl}`);
  const out = $("diag-out");
  out.textContent = lines.join("\n");
  out.hidden = false;
}

// Wiring

function action(id, fn) {
  $(id).addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    setError(null);
    try {
      await fn();
    } catch (err) {
      setError(err);
    } finally {
      btn.disabled = false;
      if (id.startsWith("approve") || id === "deny") renderActions();
    }
  });
}

async function loadConfig() {
  state.config = await api("GET", "/api/web/config");
}

async function main() {
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch((e) => console.warn("service worker", e));
  }
  onWebCryptoFallback(() => setError("WebCrypto produced an invalid Ed25519 signature; fell back to noble-ed25519 for it."));
  state.impl = await useImpl(pref("impl", "auto"));
  $("impl-pref").value = pref("impl", "auto");
  await loadConfig();
  render();
  renderEnv();

  action("pair-create", () => pair(true));
  action("pair-existing", () => pair(false));
  action("add-key", () => {
    show("pair", true);
    $("pair-code").value = "";
    $("pair-code").placeholder = "not needed while logged in";
  });
  action("login", login);
  action("approve", () => approve(false));
  action("approve-grant", () => approve(true));
  action("deny", deny);
  action("grant-end", async () => endGrant());
  action("push-enable", enablePush);
  action("push-test", () => api("POST", "/api/web/push/test", {}));
  action("reload", async () => location.reload());
  action("logout", async () => {
    await api("POST", "/api/web/logout", {});
    state.events?.close();
    state.events = null;
    await loadConfig();
    render();
  });
  action("paired-key-done", async () => show("paired-key", false));
  action("diag-derive", diagDerive);
  action("diag-sign", diagSign);
  $("grant-seconds").addEventListener("change", (e) => setPref("grant", e.target.value));
  $("impl-pref").addEventListener("change", async (e) => {
    setPref("impl", e.target.value);
    state.impl = await useImpl(e.target.value);
    renderEnv();
  });
  $("history-details").addEventListener("toggle", (e) => e.target.open && renderHistory().catch(setError));
  $("devboxes-details").addEventListener("toggle", (e) => e.target.open && renderDevboxes().catch(setError));
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) endGrant();
    else if (state.events?.readyState === EventSource.CLOSED) {
      state.events = null;
      render();
    }
  });
  setInterval(tickCountdowns, 1000);
}

main().catch(setError);
