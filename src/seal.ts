import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { ed25519, x25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import { concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils";

/** The name of this way of sealing; it starts everything that is signed or bound (README.md). */
export const SUITE = "theduck-seal-1";

export type Bytes = Uint8Array;
/** Where randomness comes from: the system's, except in the test vectors. */
export type Random = (length: number) => Bytes;

export type KeyPair = { secretKey: Bytes; publicKey: Bytes };

/** One value a seal or a signature is bound to: text, or bytes. */
export type Field = string | Bytes;

/** A recipient: a phone's ID and its X25519 public key. */
export type Recipient = { id: string; publicKey: Bytes };

/** The content key, sealed to one recipient. `key` is the nonce (24 bytes) and the sealed key. */
export type WrappedKey = { to: string; ephemeral: Bytes; key: Bytes };

/** Something sealed: `box` is the nonce (24 bytes) and the ciphertext; `keys` one per recipient. */
export type Sealed = { box: Bytes; keys: WrappedKey[] };

const KEY = 32;
const NONCE = 24;
/** Plain text is padded to a multiple of this, so a seal tells little about how long its text is. */
export const PAD = 128;

/** A new Ed25519 key pair, for a phone's signatures. */
export function newSigningKey(random: Random = randomBytes): KeyPair {
  return signingKeyFrom(random(KEY));
}

export function signingKeyFrom(secretKey: Bytes): KeyPair {
  return { secretKey, publicKey: ed25519.getPublicKey(secretKey) };
}

/** A new X25519 key pair, to be sealed to. */
export function newBoxKey(random: Random = randomBytes): KeyPair {
  return boxKeyFrom(random(KEY));
}

export function boxKeyFrom(secretKey: Bytes): KeyPair {
  return { secretKey, publicKey: x25519.getPublicKey(secretKey) };
}

/**
 * The bytes a seal or a signature is bound to: SUITE, the purpose, then each field by name, sorted
 * by name. Every name and value is length-prefixed and marked as text or bytes, so no two different
 * sets of fields encode alike.
 */
export function bind(purpose: string, fields: Readonly<Record<string, Field | undefined>>): Bytes {
  const parts: Bytes[] = [text(SUITE), text(purpose)];
  for (const name of Object.keys(fields).sort()) {
    const value = fields[name];
    if (value === undefined) continue;
    parts.push(text(name), typeof value === "string" ? text(value) : bytes(value));
  }
  return concatBytes(u32(parts.length), ...parts);
}

/** Signs what `bind(purpose, fields)` gives. */
export function sign(secretKey: Bytes, purpose: string, fields: Readonly<Record<string, Field | undefined>>): Bytes {
  return ed25519.sign(bind(purpose, fields), secretKey);
}

/** Whether `signature` is `publicKey`'s over `bind(purpose, fields)`. Never throws. */
export function verify(
  publicKey: Bytes,
  signature: Bytes,
  purpose: string,
  fields: Readonly<Record<string, Field | undefined>>,
): boolean {
  try {
    return ed25519.verify(signature, bind(purpose, fields), publicKey, { zip215: false });
  } catch {
    return false;
  }
}

/**
 * Seals `plain` to each recipient, bound to `context` (from `bind`): a fresh content key seals the
 * padded text once (XChaCha20-Poly1305, `context` as associated data), and for each recipient a fresh
 * X25519 key and HKDF-SHA256 give the key that seals the content key.
 */
export function seal(
  plain: Bytes,
  recipients: readonly Recipient[],
  context: Bytes,
  random: Random = randomBytes,
): Sealed {
  if (!recipients.length) throw new Error("nobody to seal to");
  const contentKey = random(KEY);
  const nonce = random(NONCE);
  const box = concatBytes(nonce, xchacha20poly1305(contentKey, nonce, context).encrypt(pad(plain)));
  const keys = recipients.map((recipient) => {
    const ephemeral = newBoxKey(random);
    const wrapKey = wrappingKey(
      x25519.getSharedSecret(ephemeral.secretKey, recipient.publicKey),
      ephemeral.publicKey,
      recipient,
      context,
    );
    const keyNonce = random(NONCE);
    const key = concatBytes(
      keyNonce,
      xchacha20poly1305(wrapKey, keyNonce, wrapContext(recipient.id, context)).encrypt(contentKey),
    );
    return { to: recipient.id, ephemeral: ephemeral.publicKey, key };
  });
  return { box, keys };
}

/**
 * Opens a seal with one of the recipient's secret keys (a phone keeps a few box keys: the current
 * one and those it replaced lately). Undefined if none of them opens it, or anything was changed.
 */
export function open(sealed: Sealed, id: string, secretKeys: readonly Bytes[], context: Bytes): Bytes | undefined {
  if (sealed.box.length < NONCE + 16) return undefined;
  for (const wrapped of sealed.keys) {
    if (wrapped.to !== id || wrapped.key.length !== NONCE + KEY + 16) continue;
    for (const secretKey of secretKeys) {
      try {
        const recipient = { id, publicKey: x25519.getPublicKey(secretKey) };
        const wrapKey = wrappingKey(
          x25519.getSharedSecret(secretKey, wrapped.ephemeral),
          wrapped.ephemeral,
          recipient,
          context,
        );
        const contentKey = xchacha20poly1305(wrapKey, wrapped.key.subarray(0, NONCE), wrapContext(id, context)).decrypt(
          wrapped.key.subarray(NONCE),
        );
        const plain = xchacha20poly1305(contentKey, sealed.box.subarray(0, NONCE), context).decrypt(
          sealed.box.subarray(NONCE),
        );
        return unpad(plain);
      } catch {
        // Not this key, or changed on the way: try the next one.
      }
    }
  }
  return undefined;
}

/** A seal's bytes in one row, for a signature over it. */
export function sealedDigest(sealed: Sealed): Bytes {
  const parts: Bytes[] = [bytes(sealed.box)];
  for (const k of sealed.keys) parts.push(text(k.to), bytes(k.ephemeral), bytes(k.key));
  return sha256(concatBytes(text(SUITE), text("sealed"), u32(parts.length), ...parts));
}

/** Seals a JSON value (see seal). */
export function sealJson(value: unknown, recipients: readonly Recipient[], context: Bytes, random?: Random): Sealed {
  return seal(utf8ToBytes(JSON.stringify(value)), recipients, context, random);
}

/** Opens a sealed JSON value (see open). Undefined if it doesn't open or isn't JSON. */
export function openJson(sealed: Sealed, id: string, secretKeys: readonly Bytes[], context: Bytes): unknown {
  const plain = open(sealed, id, secretKeys, context);
  if (!plain) return undefined;
  try {
    return JSON.parse(utf8(plain));
  } catch {
    return undefined;
  }
}

function wrappingKey(shared: Bytes, ephemeral: Bytes, recipient: Recipient, context: Bytes): Bytes {
  return hkdf(sha256, shared, concatBytes(ephemeral, recipient.publicKey), wrapContext(recipient.id, context), KEY);
}

function wrapContext(id: string, context: Bytes): Bytes {
  return concatBytes(text(SUITE), text("key"), text(id), bytes(context));
}

/** The text, its length (4 bytes), then zeros up to a multiple of PAD. */
function pad(plain: Bytes): Bytes {
  const length = 4 + plain.length;
  const out = new Uint8Array(Math.ceil(length / PAD) * PAD);
  out.set(u32(plain.length), 0);
  out.set(plain, 4);
  return out;
}

function unpad(padded: Bytes): Bytes {
  if (padded.length < 4 || padded.length % PAD !== 0) throw new Error("not padded");
  const length = new DataView(padded.buffer, padded.byteOffset, 4).getUint32(0);
  if (length > padded.length - 4) throw new Error("not padded");
  for (let i = 4 + length; i < padded.length; i++) if (padded[i] !== 0) throw new Error("not padded");
  return padded.slice(4, 4 + length);
}

/**
 * Strict UTF-8 to text, without TextDecoder (not in every React Native engine). Throws on anything
 * that isn't well-formed UTF-8: overlong forms, surrogates, past U+10FFFF, cut-off sequences.
 */
export function utf8(b: Bytes): string {
  let out = "";
  for (let i = 0; i < b.length; ) {
    const c = b[i] as number;
    let cp: number;
    let n: number;
    if (c < 0x80) [cp, n] = [c, 0];
    else if (c >= 0xc2 && c < 0xe0) [cp, n] = [c & 0x1f, 1];
    else if (c >= 0xe0 && c < 0xf0) [cp, n] = [c & 0x0f, 2];
    else if (c >= 0xf0 && c < 0xf5) [cp, n] = [c & 0x07, 3];
    else throw new Error("not UTF-8");
    if (i + n >= b.length + (n ? 0 : 1)) throw new Error("not UTF-8");
    for (let j = 1; j <= n; j++) {
      const next = b[i + j] as number;
      if ((next & 0xc0) !== 0x80) throw new Error("not UTF-8");
      cp = (cp << 6) | (next & 0x3f);
    }
    if ((n === 2 && cp < 0x800) || (n === 3 && (cp < 0x10000 || cp > 0x10ffff)) || (cp >= 0xd800 && cp < 0xe000)) {
      throw new Error("not UTF-8");
    }
    out += String.fromCodePoint(cp);
    i += n + 1;
  }
  return out;
}

function u32(n: number): Bytes {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n);
  return out;
}

function text(value: string): Bytes {
  const b = utf8ToBytes(value);
  return concatBytes(Uint8Array.of(0), u32(b.length), b);
}

function bytes(value: Bytes): Bytes {
  return concatBytes(Uint8Array.of(1), u32(value.length), value);
}
