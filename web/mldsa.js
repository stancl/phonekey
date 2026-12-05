// ssh-mldsa44-ed25519 keys: OpenSSH's composite of ML-DSA-44 and Ed25519, as
// golang.org/x/crypto/ssh implements it. Both halves sign the same message
// representative, and the signature is the two signatures concatenated. The
// vendored noble-post-quantum signs the ML-DSA-44 half, and noble-ed25519 the
// Ed25519 one.

import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import * as ed25519 from "./vendor/noble-ed25519.js";
import { concat, enc, sshString } from "./sshsig.js";

const PREFIX = enc.encode("CompositeAlgorithmSignatures2025");
const LABEL = enc.encode("COMPSIG-MLDSA44-Ed25519-SHA512");

// The seed is the composite private key: the 32-byte ML-DSA-44 seed, then the
// 32-byte Ed25519 seed.
export const SEED_LENGTH = 64;

export async function fromSeed(seed) {
  const { publicKey: mldsaPub, secretKey } = ml_dsa44.keygen(seed.subarray(0, 32));
  const edSeed = seed.slice(32);
  const edPub = await ed25519.getPublicKeyAsync(edSeed);
  let live = true;
  return {
    publicKey: concat(sshString("ssh-mldsa44-ed25519"), sshString(concat(mldsaPub, edPub))),
    sign: async (data) => {
      if (!live) throw new Error("key was wiped");
      // The message representative: prefix, label, the (empty) context's
      // length and the context, and the message's SHA-512 hash.
      const hash = new Uint8Array(await crypto.subtle.digest("SHA-512", data));
      const m = concat(PREFIX, LABEL, new Uint8Array(1), hash);
      return concat(ml_dsa44.sign(m, secretKey, { context: LABEL }), await ed25519.signAsync(m, edSeed));
    },
    wipe: () => {
      live = false;
      secretKey.fill(0);
      edSeed.fill(0);
    },
  };
}
