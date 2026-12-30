import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";
import { describe, expect, it } from "vitest";
import {
  ANSWER_KEY,
  type AnswerStatement,
  bind,
  boxKeyFrom,
  newBoxKey,
  newSigningKey,
  open,
  openAnswer,
  openJson,
  openNote,
  PAD,
  type Sealed,
  seal,
  sealAnswer,
  sealJson,
  sealNote,
  signDevice,
  signingKeyFrom,
  signQuack,
  utf8,
  verify,
  verifyAnswer,
  verifyDevice,
  verifyQuack,
} from "../src/index.ts";

// Randomness for the vectors (README.md): SHA-256 of the seed and a counter byte, as many bytes as asked.
function counter(seed: string) {
  let n = 0;
  return (length: number) => {
    let out: Uint8Array = new Uint8Array(0);
    while (out.length < length) out = concatBytes(out, sha256(concatBytes(utf8ToBytes(seed), Uint8Array.of(n++))));
    return out.slice(0, length);
  };
}
const key = (name: string) => sha256(utf8ToBytes(name));
const hex = (sealed: Sealed) => ({
  box: bytesToHex(sealed.box),
  keys: sealed.keys.map((k) => ({ to: k.to, ephemeral: bytesToHex(k.ephemeral), key: bytesToHex(k.key) })),
});
const flip = (b: Uint8Array, at: number) => {
  const out = b.slice();
  out[at] = (out[at] ?? 0) ^ 1;
  return out;
};

const anna = signingKeyFrom(key("anna signing"));
const ben = signingKeyFrom(key("ben signing"));
const annaBox = boxKeyFrom(key("anna box"));
const benBox = boxKeyFrom(key("ben box"));
const answerKey = boxKeyFrom(key("answer key"));
const space = "at:space/did:plc:anna/social.theduck.pair/did:plc:ben";
const device = {
  space,
  account: "did:plc:anna",
  device: "3lc2abcdefg22",
  signingKey: anna.publicKey,
  boxKey: annaBox.publicKey,
  boxKeySince: "2026-12-29T10:00:00.000Z",
};
const quack = {
  space,
  author: "did:plc:anna",
  to: "did:plc:ben",
  createdAt: "2026-12-29T12:00:00.000Z",
  device: "3lc2abcdefg22",
};
const answer: AnswerStatement = {
  space,
  author: "did:plc:ben",
  asker: "did:plc:anna",
  quack: "3lc2quackquak",
  answerKey: answerKey.publicKey,
  device: "3lc2bbbbbbb22",
  createdAt: "2026-12-29T12:05:00.000Z",
};
const content = {
  position: { geo: { latitude: "52.5", longitude: "13.4" }, accuracy: 20, measuredAt: "2026-12-29T12:04:58.000Z" },
};

describe("test vectors (README.md)", () => {
  it("binds fields by name, sorted, length-prefixed and typed", () => {
    expect(bytesToHex(bind("example", { b: "two", a: Uint8Array.of(1, 2, 3) }))).toBe(
      "00000006000000000e7468656475636b2d7365616c2d3100000000076578616d706c650000000001610100000003010203000000000162000000000374776f",
    );
  });

  it("makes the keys from their secrets", () => {
    expect(bytesToHex(anna.publicKey)).toBe("778cc98475594a1424df3d0cc675a715fe7fbee607f04d6766a8394a0d423c0d");
    expect(bytesToHex(annaBox.publicKey)).toBe("d7c761e5bf7646a533d181f2705da8337dae22dde4a5652356453b40d500af49");
    expect(bytesToHex(benBox.publicKey)).toBe("c385196aa9dbfb5854052deb9644397945bb012c6966e5491112b13250d3845b");
    expect(bytesToHex(answerKey.publicKey)).toBe("796da2a7d4e2a15d42c45ff6f6a1b16678dcd4cb44993240c3c6700e52a3a638");
  });

  it("signs a device record", () => {
    expect(bytesToHex(signDevice(anna.secretKey, device))).toBe(
      "6794f4f2b99c43709dc65fc232b9e46ec7a776f0c9263471095fb6fe0636dd32dc14c0b5e81cb398bf53b403cb4fd720a9a0e2e8dbd73ccbe9b0fdf0c92f8d0e",
    );
  });

  it("seals a quack's note and signs the quack", () => {
    const note = sealNote(
      "where are you?",
      [{ id: "3lc2bbbbbbb22", publicKey: benBox.publicKey }],
      quack,
      counter("note"),
    );
    expect(hex(note)).toEqual({
      box: "630a0d62519a0248a6764de3c8b6d7220fedb688f7097daf72d70443d3477c255d17f513531142eead77ae9516ed132b3bca83867ccb2110ccc3b39de0a401821a65ea41487bd8c8ecbc86b7c6ea162be8d7a3c5fd0c5e1cd073247a64d4e1b720b87ff5213e694e934c5bc033f53e0a1a579ed1a41102aaf384bd431da24602dccffc447377b97db1cc96031f6c1d507c2f9c07e61c154b2fb99017658f8339a089489da4caed91",
      keys: [
        {
          to: "3lc2bbbbbbb22",
          ephemeral: "a7d3076609eb844a8e256357c46cb67ee14a186e86fe7b9a8bba6025c8e49641",
          key: "99c84ee3e53bacacd74d92736af0e4c59e2425174972df72109446ab0e5fcc9b88ea2e250f6bd4f7865a23a11f46dab72968a293d8011f58d19babccea28b5a7e9286dea5302c8c5",
        },
      ],
    });
    expect(bytesToHex(signQuack(anna.secretKey, { ...quack, answerKey: answerKey.publicKey }, note))).toBe(
      "09469b2d802dc379486f2a3a0f0318369b1686d4244131cc76b46abfb5daa1834893ca5bcbd3667879c95ab5b0d06f4b902d3937aa6c7c9320a99d283832570e",
    );
    expect(openNote(note, "3lc2bbbbbbb22", [benBox.secretKey], quack)).toBe("where are you?");
  });

  it("seals and signs an answer", () => {
    const { sealed, sig } = sealAnswer(content, answer, ben.secretKey, counter("answer"));
    expect(hex(sealed)).toEqual({
      box: "03d29e112746f854af7cd41baed520ab88d1d97a4a01bc46b06634108102405c713e1c48d4d68df375669d2e9065038ff6c774d0f215591f8327acc4f0b462dbb71deed770cd44c61301109cd52d0a85c5afc4bf9e9ed6fbd1be40be17f07f16894dd0ed4cc9cd9d6406725cbaf244f9126bf1958b87f2b5ff504ea06ff956147d1b1f8ae16a6bccc8e1d7a1fa5558682e8b6967fb388ae57dd8ca08432d2501c79c655131019337",
      keys: [
        {
          to: ANSWER_KEY,
          ephemeral: "a6e0158f00eeb13543f3923f721ce53e14b4a3ee85a7fe2481f00268e795c368",
          key: "c157886b56d6969fb106e4b433bae7257ec32988b21466b5923b7642150c48cec27e8342d3fe46bda2eb427738788756376fd1720d50e54ab496668e49be532403323991baafb118",
        },
      ],
    });
    expect(bytesToHex(sig)).toBe(
      "5a207d4f8471339d450a15b02efb0215e81bdb10ece7426a5271068f5bfc4f831ea3605891d8d5eedb1e3abfcf9d102a28d2c7668d9b9c4826c71ae118797301",
    );
    expect(openAnswer(sealed, sig, answer, ben.publicKey, answerKey.secretKey)).toEqual(content);
  });
});

describe("utf8", () => {
  it("reads well-formed UTF-8 and refuses the rest", () => {
    for (const text of ["", "plain", "Café 🦆 ✓", "\u{10FFFF}\u0800\u07FF"]) {
      expect(utf8(utf8ToBytes(text))).toBe(text);
    }
    for (const bad of ["c0af", "e080af", "eda080", "f4908080", "f5", "e282", "80", "ff"]) {
      expect(() => utf8(hexToBytes(bad))).toThrow();
    }
  });
});

describe("bind", () => {
  it("keeps different fields apart", () => {
    const hexOf = (b: Uint8Array) => bytesToHex(b);
    expect(hexOf(bind("p", { a: "bc" }))).not.toBe(hexOf(bind("p", { ab: "c" })));
    expect(hexOf(bind("p", { a: "x" }))).not.toBe(hexOf(bind("q", { a: "x" })));
    expect(hexOf(bind("p", { a: "x" }))).not.toBe(hexOf(bind("p", { a: utf8ToBytes("x") })));
    expect(hexOf(bind("p", { a: "x", b: undefined }))).toBe(hexOf(bind("p", { a: "x" })));
    expect(hexOf(bind("p", { a: "x", b: "y" }))).toBe(hexOf(bind("p", { b: "y", a: "x" })));
  });
});

describe("seal and open", () => {
  const context = bind("test", { record: "one" });
  const phones = [newBoxKey(), newBoxKey(), newBoxKey()];
  const recipients = phones.map((k, i) => ({ id: `phone${i}`, publicKey: k.publicKey }));

  it("opens for each recipient and nobody else", () => {
    const sealed = seal(utf8ToBytes("hello"), recipients, context);
    phones.forEach((k, i) => {
      expect(utf8(open(sealed, `phone${i}`, [k.secretKey], context) ?? new Uint8Array())).toBe("hello");
    });
    expect(open(sealed, "phone0", [phones[1]?.secretKey as Uint8Array], context)).toBeUndefined();
    expect(open(sealed, "phone3", [newBoxKey().secretKey], context)).toBeUndefined();
  });

  it("opens with a replaced key the phone still keeps", () => {
    const old = newBoxKey();
    const sealed = sealJson({ a: 1 }, [{ id: "p", publicKey: old.publicKey }], context);
    expect(openJson(sealed, "p", [newBoxKey().secretKey, old.secretKey], context)).toEqual({ a: 1 });
  });

  it("doesn't open in another context", () => {
    const sealed = sealJson({ a: 1 }, recipients, context);
    expect(openJson(sealed, "phone0", [phones[0]?.secretKey as Uint8Array], bind("test", { record: "two" }))).toBe(
      undefined,
    );
  });

  it("doesn't open once any byte has changed", () => {
    const sealed = sealJson({ a: 1 }, recipients.slice(0, 1), context);
    const k = sealed.keys[0];
    if (!k) throw new Error("no key");
    const secret = [phones[0]?.secretKey as Uint8Array];
    for (const at of [0, 23, 24, sealed.box.length - 1]) {
      expect(openJson({ ...sealed, box: flip(sealed.box, at) }, "phone0", secret, context)).toBeUndefined();
    }
    for (const at of [0, 24, k.key.length - 1]) {
      expect(
        openJson({ ...sealed, keys: [{ ...k, key: flip(k.key, at) }] }, "phone0", secret, context),
      ).toBeUndefined();
    }
    expect(openJson({ ...sealed, keys: [{ ...k, ephemeral: flip(k.ephemeral, 3) }] }, "phone0", secret, context)).toBe(
      undefined,
    );
    expect(openJson({ ...sealed, box: sealed.box.slice(0, 30) }, "phone0", secret, context)).toBeUndefined();
  });

  it("pads, so notes of different lengths seal to the same size", () => {
    const short = sealJson({ note: "hi" }, recipients, context);
    const long = sealJson({ note: "x".repeat(100) }, recipients, context);
    expect(short.box.length).toBe(long.box.length);
    expect((short.box.length - 24 - 16) % PAD).toBe(0);
  });

  it("refuses to seal to nobody", () => {
    expect(() => seal(utf8ToBytes("x"), [], context)).toThrow();
  });
});

describe("records", () => {
  it("trusts a device record only as signed", () => {
    const sig = signDevice(anna.secretKey, device);
    expect(verifyDevice(device, sig)).toBe(true);
    expect(verifyDevice({ ...device, boxKey: benBox.publicKey }, sig)).toBe(false);
    expect(verifyDevice({ ...device, space: `${space}x` }, sig)).toBe(false);
    expect(verifyDevice({ ...device, account: "did:plc:ben" }, sig)).toBe(false);
    // Someone else's key can't sign for a record that names Anna's.
    expect(verifyDevice(device, signDevice(ben.secretKey, device))).toBe(false);
  });

  it("binds a quack's one-time key and note to its phone's signature", () => {
    const signed = { ...quack, answerKey: answerKey.publicKey };
    const note = sealNote("hi", [{ id: "b", publicKey: benBox.publicKey }], quack);
    const sig = signQuack(anna.secretKey, signed, note);
    expect(verifyQuack(anna.publicKey, signed, note, sig)).toBe(true);
    expect(verifyQuack(anna.publicKey, signed, undefined, sig)).toBe(false);
    expect(verifyQuack(anna.publicKey, { ...signed, answerKey: newBoxKey().publicKey }, note, sig)).toBe(false);
    expect(verifyQuack(anna.publicKey, { ...signed, to: "did:plc:carl" }, note, sig)).toBe(false);
    expect(verifyQuack(ben.publicKey, signed, note, sig)).toBe(false);
    const other = sealNote("hi", [{ id: "b", publicKey: benBox.publicKey }], quack);
    expect(verifyQuack(anna.publicKey, signed, other, sig)).toBe(false);
  });

  it("doesn't open a quack's note for another quack", () => {
    const note = sealNote("hi", [{ id: "b", publicKey: benBox.publicKey }], quack);
    expect(openNote(note, "b", [benBox.secretKey], quack)).toBe("hi");
    expect(
      openNote(note, "b", [benBox.secretKey], { ...quack, createdAt: "2026-12-29T12:00:01.000Z" }),
    ).toBeUndefined();
    expect(openNote(note, "b", [annaBox.secretKey], quack)).toBeUndefined();
  });

  it("opens an answer only for its quack, signed by its phone", () => {
    const { sealed, sig } = sealAnswer(content, answer, ben.secretKey);
    expect(openAnswer(sealed, sig, answer, ben.publicKey, answerKey.secretKey)).toEqual(content);
    // Moved to another quack, or said to be from another phone: no.
    expect(openAnswer(sealed, sig, { ...answer, quack: "3lc2otherquak" }, ben.publicKey, answerKey.secretKey)).toBe(
      undefined,
    );
    expect(openAnswer(sealed, sig, { ...answer, device: "3lc2ccccccc22" }, ben.publicKey, answerKey.secretKey)).toBe(
      undefined,
    );
    // Signed by a key the app doesn't trust for that phone: no.
    expect(openAnswer(sealed, sig, answer, newSigningKey().publicKey, answerKey.secretKey)).toBeUndefined();
    // Re-sealed by someone who knows the quack's public key, without the phone's signing key: no.
    const forged = sealAnswer({ position: { ...content.position, accuracy: 5 } }, answer, newSigningKey().secretKey);
    expect(openAnswer(forged.sealed, forged.sig, answer, ben.publicKey, answerKey.secretKey)).toBeUndefined();
    expect(openAnswer(forged.sealed, sig, answer, ben.publicKey, answerKey.secretKey)).toBeUndefined();
    expect(verifyAnswer(sealed, sig, answer, ben.publicKey)).toBe(true);
    expect(verifyAnswer(sealed, sig, { ...answer, asker: "did:plc:carl" }, ben.publicKey)).toBe(false);
    // Once the one-time key is gone, nobody can open it, also not with the box keys.
    expect(openAnswer(sealed, sig, answer, ben.publicKey, benBox.secretKey)).toBeUndefined();
  });

  it("checks signatures without throwing on nonsense", () => {
    expect(verify(hexToBytes("00"), hexToBytes("00"), "x", {})).toBe(false);
    expect(verify(anna.publicKey, new Uint8Array(64), "x", {})).toBe(false);
  });
});
