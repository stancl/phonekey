// ECDSA P-384 keys (ecdsa-sha2-nistp384). noble-curves turns the seed into
// the private scalar (randomSecretKey: the seed mod n-1, plus 1) and computes
// the public point; WebCrypto signs.

import { p384 } from "@noble/curves/nist.js";
import { concat, fromHex, mpint, sshString } from "./sshsig.js";

// The PKCS#8 encoding of a P-384 key around its 48-byte scalar and its
// 97-byte uncompressed public point, as Go's x509.MarshalPKCS8PrivateKey
// writes it.
const PKCS8_PREFIX = fromHex("3081b6020100301006072a8648ce3d020106052b8104002204819e30819b0201010430");
const PKCS8_PUBLIC = fromHex("a164036200");

// SEED_LENGTH is what randomSecretKey takes: 72 bytes, so reducing them
// leaves no noticeable bias.
export const SEED_LENGTH = p384.lengths.seed;

export async function fromSeed(seed) {
  const d = p384.utils.randomSecretKey(seed);
  const point = p384.getPublicKey(d, false);
  const pkcs8 = concat(PKCS8_PREFIX, d, PKCS8_PUBLIC, point);
  let key;
  try {
    key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "ECDSA", namedCurve: "P-384" }, false, ["sign"]);
  } finally {
    pkcs8.fill(0);
    d.fill(0);
  }
  return {
    publicKey: concat(sshString("ecdsa-sha2-nistp384"), sshString("nistp384"), sshString(point)),
    sign: async (data) => {
      if (!key) throw new Error("key was wiped");
      const rs = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, key, data));
      return concat(mpint(rs.subarray(0, 48)), mpint(rs.subarray(48)));
    },
    // The CryptoKey can't be zeroed; dropping the reference is all we can do.
    wipe: () => {
      key = null;
    },
  };
}
