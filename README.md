# @theduck/seal

How [The Duck?!](https://theduck.social) seals answers, and quacks' notes, between two friends'
phones. In The Duck?! you quack a friend to ask where they are, and they answer once, by hand. Both
live in an ATProto space the two friends share (a pair space). A space decides who may read it, but
the servers that keep it can read everything in it. This package is what keeps an answer's position
and note from those servers: only the phone that asked can open them.

It is plain TypeScript over the noble libraries (@noble/curves, @noble/hashes, @noble/ciphers).
Nothing in it talks to a server or keeps a key: the app keeps the keys, writes the records and decides
whom to trust.

## What it protects, and what it doesn't

- **Protected:** what an answer says (position, accuracy, time, place name and note) and a quack's
  note, from the servers that keep the pair space and from anyone who gets a copy of their data.
  Once the asking phone has read an answer, nobody can open the sealed answer again, that phone
  included; it keeps what it read, on the phone, until the answer is 24 hours old (see
  [Keys](#keys)).
- **Not hidden:** who has a pair space with whom, when quacks and answers are written, and from which
  phone. The friend sees what they're sent and can keep it.
- **Trust on first use:** a phone keeps the first signing key it sees for each of a friend's phones.
  A server that means harm from the first contact could hand over its own key instead. Later on it
  could add a phone of its own to the friend's account; the app takes a new phone, but points it out
  for a week. A server that leaks, or is broken into, learns nothing it can open.

## Keys

| Key | Kind | Kept | Used for |
| --- | --- | --- | --- |
| Signing key | Ed25519 | by the phone until sign-out | the phone's device records, quacks and answers |
| Box key | X25519 | replaced every day; a replaced one kept 2 more days | quacks' notes sealed to the phone |
| Answer key | X25519 | made for one quack; gone once its answer is read, or 12 to 24 hours after the quack if nobody answers | the answer to that quack |

A phone is the app on one phone for one account. Its ID is a TID made when it first signs in, and is
the record key of its `social.theduck.device` record in each pair. Once the asking phone has opened an
answer, it deletes the quack's answer key, so the answer can't be opened again, wherever a copy of it
is.

## Binding (`bind`)

Everything sealed or signed is bound to the record it belongs to, so it can't be moved to another
record, pair or account. `bind(purpose, fields)` is:

```
u32(count) || item(SUITE) || item(purpose) || for each field, by name in UTF-16 order: item(name) || item(value)
item(text)  = 0x00 || u32(byte length) || UTF-8 bytes
item(bytes) = 0x01 || u32(byte length) || bytes
```

`SUITE` is `theduck-seal-1`, `u32` is 4 bytes big-endian, and `count` the number of items after it.
Fields left undefined are left out.

## Sealing (`seal`, `open`)

1. Pad the plain text: its length as `u32`, the text, then zeros up to a multiple of 128 bytes.
2. Make a content key (32 random bytes) and a nonce (24), and seal the padded text with
   XChaCha20-Poly1305, the binding as associated data: `box = nonce || ciphertext`.
3. For each recipient (ID, X25519 public key): make a fresh X25519 key pair `e`, and
   `wrap = HKDF-SHA256(ikm = X25519(e, recipient), salt = e.public || recipient.public,
   info = item(SUITE) || item("key") || item(id) || item(binding), 32 bytes)`. Seal the content key
   with XChaCha20-Poly1305 under `wrap`, a fresh nonce, and the same `info` as associated data:
   `{ to: id, ephemeral: e.public, key: nonce || sealed content key }`.

Opening tries each of the phone's secret keys on each entry addressed to it, and gives nothing if
any byte was changed. A seal's digest, for signatures over it, is SHA-256 of
`item(SUITE) || item("sealed") || u32(count) || item(box) || for each key: item(to) || item(ephemeral) || item(key)`.

## Records

The records' schemas are published as ATProto lexicons: `social.theduck.defs` (`#sealed`,
`#wrappedKey`), `social.theduck.device`, `social.theduck.quack` and `social.theduck.sealedAnswer`,
resolvable through `_lexicon.theduck.social`.

| Record | Signed by | Purpose, fields | Sealed to |
| --- | --- | --- | --- |
| `social.theduck.device` | its signing key | `device`: space, account, device, signingKey, boxKey, boxKeySince | — |
| `social.theduck.quack` | the asking phone | `quack`: space, author, to, createdAt, device, answerKey, note (the note's digest) | the note, as `{ "note": … }`: the friend's phones' and the asker's other phones' box keys, bound to `note`: space, author, to, createdAt, device |
| `social.theduck.sealedAnswer` | the answering phone | `answer`: space, author, asker, quack, answerKey, device, createdAt, sealed (the digest) | the quack's answer key (recipient ID `answerKey`), bound to `answer` with the same fields but `sealed` |

`space` is the pair space's address, `author` and `account` the writer's DID, `to` and `asker` the
friend's, `quack` the quack's record key and `device` the writing phone's ID. A device record proves
only that its keys belong together. Whether a phone's signing key is trusted is the app's part: it
keeps the first key it sees for a phone, refuses a changed key for a phone it knows, and shows no
quack or answer that no trusted phone signed.

## Test vectors

`test/seal.test.ts` has them; randomness there is SHA-256 of a seed and a counter byte, and the keys
are SHA-256 of their names ("anna signing", "anna box", "ben box", "answer key", "ben signing").

- `bind("example", { b: "two", a: 0x010203 })` =
  `00000006000000000e7468656475636b2d7365616c2d3100000000076578616d706c650000000001610100000003010203000000000162000000000374776f`
- Anna's device record in `at:space/did:plc:anna/social.theduck.pair/did:plc:ben` (phone
  `3lc2abcdefg22`, box key since `2026-12-29T10:00:00.000Z`), signed:
  `6794f4f2b99c43709dc65fc232b9e46ec7a776f0c9263471095fb6fe0636dd32dc14c0b5e81cb398bf53b403cb4fd720a9a0e2e8dbd73ccbe9b0fdf0c92f8d0e`
- Her quack to did:plc:ben at `2026-12-29T12:00:00.000Z` with the note "where are you?" sealed to
  Ben's phone `3lc2bbbbbbb22` (seed "note"), and Ben's answer to quack `3lc2quackquak` (seed
  "answer"): the test gives each byte.

With Node 24 and pnpm: `pnpm install`, then `pnpm test` and `pnpm typecheck`.

The package is TypeScript source, which the app's bundler compiles; there's no JavaScript build, and
it isn't on npm.

## Status

Nobody outside has reviewed this yet, and until someone has, The Duck?! doesn't call itself
end-to-end encrypted. Reviews are welcome: open an issue here, or write to hi@birdsongapps.com about
anything you'd rather not post in public.

The package lives in The Duck?!'s app repository and is copied here when it changes.

## Licence

MIT, see [LICENSE](LICENSE).
