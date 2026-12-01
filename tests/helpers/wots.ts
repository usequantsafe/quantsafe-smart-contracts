/**
 * Client side implementation of the vault signature scheme, scheme id 1
 * ("WOTS-SHA256-N24-W16"), byte for byte identical to
 * programs/quantsafe/src/wots.rs.
 *
 *   F(vault, nonce, chain, step, x) =
 *       SHA256("QSW1" || vault || nonce_le || chain || step || x)[0..24]
 *   sk_i       = SHA256("QSSK" || seed || nonce_le || i)[0..24]
 *   pk_i       = F applied 15 times to sk_i (steps 0..14)
 *   commitment = SHA256("QSPK" || pk_0 || ... || pk_66)
 *   digest     = SHA256("QSOP" || program_id || vault || nonce_le || SHA256(payload))
 *   digits     = 64 nibbles of the digest (high nibble first), then the
 *                checksum sum(15 - m_i) as 3 big endian nibbles
 *   sig_i      = F applied m_i times to sk_i (steps 0..m_i - 1)
 *
 * Payloads are the Borsh encoding of `OpEnvelope`, produced with the program
 * IDL's types coder.
 */
import { createHash } from "crypto";
import { PublicKey } from "@solana/web3.js";

export const SCHEME_WOTS_V1 = 1;
export const N = 24;
export const W = 16;
export const CHAIN_STEPS = W - 1;
export const MSG_DIGITS = 64;
export const CHECKSUM_DIGITS = 3;
export const CHAINS = MSG_DIGITS + CHECKSUM_DIGITS;
export const SIG_LEN = CHAINS * N;
export const SIG_CHUNK_LEN = SIG_LEN / 2;
export const MAX_PAYLOAD_LEN = 640;

const CHAIN_TAG = Buffer.from("QSW1");
const PK_TAG = Buffer.from("QSPK");
const OP_TAG = Buffer.from("QSOP");
const SK_TAG = Buffer.from("QSSK");

type Bytes = Uint8Array | Buffer;

function sha256(...parts: Bytes[]): Buffer {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
}

function u64le(n: number | bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
}

function key32(k: PublicKey | Bytes): Buffer {
  const b = k instanceof PublicKey ? k.toBuffer() : Buffer.from(k);
  if (b.length !== 32) throw new Error("expected 32 bytes");
  return b;
}

/**
 * Applies steps `start, start + 1, ..., start + steps - 1` of chain `chain`
 * to `value` and returns the result.
 */
export function chain(
  vault: PublicKey | Bytes,
  nonce: number | bigint,
  chainIndex: number,
  start: number,
  steps: number,
  value: Bytes
): Buffer {
  // 4 tag + 32 vault + 8 nonce + 1 chain + 1 step + 24 value = 70 bytes.
  const buf = Buffer.alloc(70);
  CHAIN_TAG.copy(buf, 0);
  key32(vault).copy(buf, 4);
  u64le(nonce).copy(buf, 36);
  buf[44] = chainIndex;
  let x: Buffer = Buffer.from(value);
  for (let step = start; step < start + steps; step++) {
    buf[45] = step;
    x.copy(buf, 46);
    x = sha256(buf).subarray(0, N);
  }
  return x;
}

/** `sk_i = SHA256("QSSK" || seed || nonce_le || i)[0..24]`. */
export function secretKey(seed: Bytes, nonce: number | bigint, i: number): Buffer {
  if (seed.length !== 32) throw new Error("seed must be 32 bytes");
  return sha256(SK_TAG, seed, u64le(nonce), Buffer.from([i])).subarray(0, N);
}

/** The 67 public key chain ends of the one time key for (seed, vault, nonce). */
export function publicKeys(seed: Bytes, vault: PublicKey | Bytes, nonce: number | bigint): Buffer[] {
  const out: Buffer[] = [];
  for (let i = 0; i < CHAINS; i++) {
    out.push(chain(vault, nonce, i, 0, CHAIN_STEPS, secretKey(seed, nonce, i)));
  }
  return out;
}

/** `SHA256("QSPK" || pk_0 || ... || pk_66)`. */
export function compressPublicKeys(pks: Bytes[]): Buffer {
  return sha256(PK_TAG, ...pks);
}

/** Commitment of the one time key for (seed, vault, nonce). */
export function commitment(seed: Bytes, vault: PublicKey | Bytes, nonce: number | bigint): Buffer {
  return compressPublicKeys(publicKeys(seed, vault, nonce));
}

/** Digest a vault operation signature covers. */
export function opDigest(
  programId: PublicKey | Bytes,
  vault: PublicKey | Bytes,
  nonce: number | bigint,
  payload: Bytes
): Buffer {
  return sha256(OP_TAG, key32(programId), key32(vault), u64le(nonce), sha256(payload));
}

/** 64 message digits (high nibble first) followed by the 3 checksum digits. */
export function digits(digest: Bytes): number[] {
  if (digest.length !== 32) throw new Error("digest must be 32 bytes");
  const out: number[] = [];
  let checksum = 0;
  for (const byte of digest) {
    const hi = byte >> 4;
    const lo = byte & 0x0f;
    out.push(hi, lo);
    checksum += CHAIN_STEPS - hi + (CHAIN_STEPS - lo);
  }
  out.push((checksum >> 8) & 0x0f, (checksum >> 4) & 0x0f, checksum & 0x0f);
  return out;
}

/** Signs `digest` with the one time key for (seed, vault, nonce). */
export function signDigest(
  seed: Bytes,
  vault: PublicKey | Bytes,
  nonce: number | bigint,
  digest: Bytes
): Buffer {
  const d = digits(digest);
  const parts: Buffer[] = [];
  for (let i = 0; i < CHAINS; i++) {
    parts.push(chain(vault, nonce, i, 0, d[i], secretKey(seed, nonce, i)));
  }
  return Buffer.concat(parts);
}

/** What the program does: recompute the commitment from a signature. */
export function recoverCommitment(
  vault: PublicKey | Bytes,
  nonce: number | bigint,
  digest: Bytes,
  sig: Bytes
): Buffer {
  if (sig.length !== SIG_LEN) throw new Error("signature must be 1608 bytes");
  const d = digits(digest);
  const pks: Buffer[] = [];
  for (let i = 0; i < CHAINS; i++) {
    const start = i * N;
    pks.push(chain(vault, nonce, i, d[i], CHAIN_STEPS - d[i], sig.subarray(start, start + N)));
  }
  return compressPublicKeys(pks);
}

/** The two 804 byte chunks `write_signature` takes. */
export function signatureChunks(sig: Bytes): [Buffer, Buffer] {
  const b = Buffer.from(sig);
  return [b.subarray(0, SIG_CHUNK_LEN), b.subarray(SIG_CHUNK_LEN)];
}

// ---------------------------------------------------------------------------
// Payload encoding
// ---------------------------------------------------------------------------

/** Minimal view of an Anchor types coder (`program.coder.types`). */
export interface TypesCoder {
  encode(typeName: string, value: any): Buffer;
  decode(typeName: string, data: Buffer): any;
}

/**
 * Borsh encoding of an `OpEnvelope` with the IDL's types coder. Values use
 * Anchor's camelCase JS form, for example
 * `{ nextCommitment: [...32], op: { withdraw: { asset: { sol: {} }, amount, destination } } }`.
 */
export function encodeEnvelope(coder: TypesCoder, envelope: any): Buffer {
  const bytes = coder.encode("opEnvelope", envelope);
  if (bytes.length === 0 || bytes.length > MAX_PAYLOAD_LEN) {
    throw new Error(`payload is ${bytes.length} bytes; it must be 1 to ${MAX_PAYLOAD_LEN}`);
  }
  return bytes;
}

// ---------------------------------------------------------------------------
// Key chain for one vault
// ---------------------------------------------------------------------------

/**
 * One time keys of one vault, derived from a 32 byte seed. Every vault
 * operation uses the key for the vault's current nonce and names the
 * commitment for the next nonce.
 */
export class WotsKeychain {
  constructor(
    readonly seed: Buffer,
    readonly vault: PublicKey,
    readonly programId: PublicKey
  ) {
    if (seed.length !== 32) throw new Error("seed must be 32 bytes");
  }

  commitment(nonce: number | bigint): Buffer {
    return commitment(this.seed, this.vault, nonce);
  }

  digest(nonce: number | bigint, payload: Bytes): Buffer {
    return opDigest(this.programId, this.vault, nonce, payload);
  }

  sign(nonce: number | bigint, payload: Bytes): Buffer {
    return signDigest(this.seed, this.vault, nonce, this.digest(nonce, payload));
  }
}
