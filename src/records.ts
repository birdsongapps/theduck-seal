import {
  type Bytes,
  bind,
  openJson,
  type Random,
  type Recipient,
  type Sealed,
  sealedDigest,
  sealJson,
  sign,
  verify,
} from "./seal.ts";

/**
 * What a phone says about itself in a pair (social.theduck.device): for this account in this pair
 * space, the phone `device` signs with `signingKey` and can be sealed to with `boxKey`, since
 * `boxKeySince`.
 */
export type DeviceStatement = {
  space: string;
  account: string;
  device: string;
  signingKey: Bytes;
  boxKey: Bytes;
  boxKeySince: string;
};

export function signDevice(signingSecret: Bytes, d: DeviceStatement): Bytes {
  return sign(signingSecret, "device", deviceFields(d));
}

/** Whether the device record is signed by the signing key it names. Trusting that key is the app's part. */
export function verifyDevice(d: DeviceStatement, signature: Bytes): boolean {
  return verify(d.signingKey, signature, "device", deviceFields(d));
}

/** A quack (social.theduck.quack) as its phone signs it. `answerKey` is the quack's one-time key. */
export type QuackStatement = {
  space: string;
  author: string;
  to: string;
  createdAt: string;
  device: string;
  answerKey: Bytes;
};

/** Seals a quack's note to the friend's phones and the asker's other phones. */
export function sealNote(
  note: string,
  recipients: readonly Recipient[],
  q: Omit<QuackStatement, "answerKey">,
  random?: Random,
): Sealed {
  return sealJson({ note }, recipients, noteContext(q), random);
}

/** A quack's note, opened by phone `device` with its box keys; undefined if it can't. */
export function openNote(
  sealed: Sealed,
  device: string,
  boxSecrets: readonly Bytes[],
  q: Omit<QuackStatement, "answerKey">,
): string | undefined {
  const value = openJson(sealed, device, boxSecrets, noteContext(q));
  return isObject(value) && typeof value.note === "string" ? value.note : undefined;
}

export function signQuack(signingSecret: Bytes, q: QuackStatement, note?: Sealed): Bytes {
  return sign(signingSecret, "quack", quackFields(q, note));
}

export function verifyQuack(signingKey: Bytes, q: QuackStatement, note: Sealed | undefined, signature: Bytes): boolean {
  return verify(signingKey, signature, "quack", quackFields(q, note));
}

/**
 * An answer (social.theduck.sealedAnswer): `author` answers `asker`'s quack `quack`, whose one-time
 * key is `answerKey`, from phone `device`.
 */
export type AnswerStatement = {
  space: string;
  author: string;
  asker: string;
  quack: string;
  answerKey: Bytes;
  device: string;
  createdAt: string;
};

/** The one recipient of an answer: the quack's one-time key. */
export const ANSWER_KEY = "answerKey";

/** Seals what an answer says to the quack's one-time key, and signs it. */
export function sealAnswer(
  content: unknown,
  a: AnswerStatement,
  signingSecret: Bytes,
  random?: Random,
): { sealed: Sealed; sig: Bytes } {
  const sealed = sealJson(content, [{ id: ANSWER_KEY, publicKey: a.answerKey }], answerContext(a), random);
  return { sealed, sig: sign(signingSecret, "answer", { ...answerFields(a), sealed: sealedDigest(sealed) }) };
}

/** Whether the answer is signed by `signingKey` (the answering phone's), for exactly this quack. */
export function verifyAnswer(sealed: Sealed, signature: Bytes, a: AnswerStatement, signingKey: Bytes): boolean {
  return verify(signingKey, signature, "answer", { ...answerFields(a), sealed: sealedDigest(sealed) });
}

/**
 * What an answer says, if it's signed by `signingKey` (the answering phone's, as the app trusts it)
 * and opens with the quack's one-time secret key. Undefined otherwise.
 */
export function openAnswer(
  sealed: Sealed,
  signature: Bytes,
  a: AnswerStatement,
  signingKey: Bytes,
  answerSecret: Bytes,
): unknown {
  if (!verifyAnswer(sealed, signature, a, signingKey)) return undefined;
  return openJson(sealed, ANSWER_KEY, [answerSecret], answerContext(a));
}

function deviceFields(d: DeviceStatement) {
  return {
    space: d.space,
    account: d.account,
    device: d.device,
    signingKey: d.signingKey,
    boxKey: d.boxKey,
    boxKeySince: d.boxKeySince,
  };
}

function noteContext(q: Omit<QuackStatement, "answerKey">): Bytes {
  return bind("note", { space: q.space, author: q.author, to: q.to, createdAt: q.createdAt, device: q.device });
}

function quackFields(q: QuackStatement, note: Sealed | undefined) {
  return {
    space: q.space,
    author: q.author,
    to: q.to,
    createdAt: q.createdAt,
    device: q.device,
    answerKey: q.answerKey,
    note: note ? sealedDigest(note) : undefined,
  };
}

function answerFields(a: AnswerStatement) {
  return {
    space: a.space,
    author: a.author,
    asker: a.asker,
    quack: a.quack,
    answerKey: a.answerKey,
    device: a.device,
    createdAt: a.createdAt,
  };
}

function answerContext(a: AnswerStatement): Bytes {
  return bind("answer", answerFields(a));
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
