// The key types the page derives from a passkey's PRF output, most preferred
// first: logging in and approving use the first type a passkey has
// registered. Each type has its own HKDF info string, fixed for good, so its
// keys are independent of the other types' keys. internal/keyderive mirrors
// this list.
//
// A type's derive(seed) returns { publicKey, sign, wipe }: the SSH public key
// blob, sign(data) resolving to the blob of an SSH signature whose format is
// the type's name, and wipe(), after which it can't sign and the secrets the
// page holds for it are zeroed. It copies whatever it keeps of the seed.

import * as ed25519 from "./ed25519.js";
import * as mldsa from "./mldsa.js";
import * as p384 from "./p384.js";
import { authorizedKey, concat, fingerprint, sshString } from "./sshsig.js";

export const KEY_TYPES = [
  {
    name: "ssh-mldsa44-ed25519",
    info: "phonekey ssh-mldsa44-ed25519 seed v1",
    seedLength: mldsa.SEED_LENGTH,
    derive: mldsa.fromSeed,
  },
  {
    name: "ecdsa-sha2-nistp384",
    info: "phonekey ecdsa-sha2-nistp384 seed v1",
    seedLength: p384.SEED_LENGTH,
    derive: p384.fromSeed,
  },
  {
    name: "ssh-ed25519",
    info: "phonekey ssh-ed25519 seed v1",
    seedLength: 32,
    async derive(seed) {
      const k = await ed25519.fromSeed(seed);
      return { ...k, publicKey: concat(sshString(this.name), sshString(k.pub)) };
    },
  },
];

// deriveSeed is HKDF-SHA-256 over the PRF output, with an empty salt and
// the type's info string.
export async function deriveSeed(prf, info, length) {
  const ikm = await crypto.subtle.importKey("raw", prf, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(info) },
    ikm,
    length * 8,
  );
  return new Uint8Array(bits);
}

// deriveKeys derives a key of every type from a PRF output, which it wipes.
// The keyring's keys also carry type, authorized (the authorized_keys line
// without a comment) and fingerprint.
export async function deriveKeys(prf) {
  const keys = [];
  try {
    for (const t of KEY_TYPES) {
      const seed = await deriveSeed(prf, t.info, t.seedLength);
      try {
        const k = await t.derive(seed);
        keys.push(k);
        k.type = t.name;
        k.authorized = authorizedKey(t.name, k.publicKey);
        k.fingerprint = await fingerprint(k.publicKey);
      } finally {
        seed.fill(0);
      }
    }
  } catch (e) {
    for (const k of keys) k.wipe();
    throw e;
  } finally {
    prf.fill(0);
  }
  return {
    keys,
    find: (authorized) => keys.find((k) => k.authorized === authorized),
    wipe: () => keys.forEach((k) => k.wipe()),
  };
}
