import { createHash } from "crypto";
import { PublicKey } from "@solana/web3.js";
import * as anchor from "@coral-xyz/anchor";
import { assert } from "chai";
import idl from "../target/idl/quantsafe.json";
import { Quantsafe } from "../target/types/quantsafe";
import {
  CHAINS,
  SIG_LEN,
  commitment,
  digits,
  encodeEnvelope,
  opDigest,
  recoverCommitment,
  signDigest,
} from "./helpers/wots";

// Fixed vector shared with programs/quantsafe/src/wots.rs (`fixed_test_vector`).
const PROGRAM_ID = new PublicKey("2oXbCoD5JXXEV4wMmyPZ67Nd7632TseDfVfKGevKSzmL");
const SEED = Buffer.alloc(32, 0x07);
const VAULT = new PublicKey(Buffer.alloc(32, 0x01));
const PAYLOAD = Buffer.from("quantsafe");
const TV = {
  commitment0: "ebd46d0c54d61798d8a0b03d866d1c357d7af468794a55975db9bd536898a2d2",
  digest: "90c4a9ebc2458491500f5343a6c11b02eebae34e479dd17f13ec31a7b4ced898",
  sigSha256: "8cf36336be3e8b0a11b593d1367bcf10ebce270e932ac90e7c4e9564375a261e",
  sigFirst24: "e74d5894d105e919c7fd4cc985697e26313f562f667a367b",
  commitment1: "41ae8302b6c35d8b57e9468d23cb707d780e79b7abbb80f9015944b7f623bfba",
};

describe("wots client helper", () => {
  it("reproduces the Rust test vector byte for byte", () => {
    const digest = opDigest(PROGRAM_ID, VAULT, 0, PAYLOAD);
    const sig = signDigest(SEED, VAULT, 0, digest);
    assert.equal(commitment(SEED, VAULT, 0).toString("hex"), TV.commitment0);
    assert.equal(digest.toString("hex"), TV.digest);
    assert.equal(sig.length, SIG_LEN);
    assert.equal(createHash("sha256").update(sig).digest("hex"), TV.sigSha256);
    assert.equal(sig.subarray(0, 24).toString("hex"), TV.sigFirst24);
    assert.equal(commitment(SEED, VAULT, 1).toString("hex"), TV.commitment1);
    assert.equal(recoverCommitment(VAULT, 0, digest, sig).toString("hex"), TV.commitment0);
  });

  it("computes digits and the checksum like the program", () => {
    const zero = digits(Buffer.alloc(32, 0));
    assert.equal(zero.length, CHAINS);
    assert.deepEqual(zero.slice(64), [3, 12, 0]);
    const full = digits(Buffer.alloc(32, 0xff));
    assert.deepEqual(full.slice(64), [0, 0, 0]);
    const mixed = digits(Buffer.alloc(32, 0xa5));
    assert.deepEqual(mixed.slice(0, 2), [0x0a, 0x05]);
    assert.deepEqual(mixed.slice(64), [1, 14, 0]);
  });

  it("rejects a tampered signature, digest, nonce or vault", () => {
    const digest = opDigest(PROGRAM_ID, VAULT, 3, PAYLOAD);
    const sig = signDigest(SEED, VAULT, 3, digest);
    const good = commitment(SEED, VAULT, 3).toString("hex");
    assert.equal(recoverCommitment(VAULT, 3, digest, sig).toString("hex"), good);
    for (const pos of [0, 803, 804, 1607]) {
      const bad = Buffer.from(sig);
      bad[pos] ^= 1;
      assert.notEqual(recoverCommitment(VAULT, 3, digest, bad).toString("hex"), good);
    }
    const otherDigest = opDigest(PROGRAM_ID, VAULT, 3, Buffer.from("quantsafE"));
    assert.notEqual(recoverCommitment(VAULT, 3, otherDigest, sig).toString("hex"), good);
    assert.notEqual(recoverCommitment(VAULT, 4, digest, sig).toString("hex"), good);
    const otherVault = new PublicKey(Buffer.alloc(32, 0x02));
    assert.notEqual(recoverCommitment(otherVault, 3, digest, sig).toString("hex"), good);
  });

  it("encodes OpEnvelope with the IDL coder exactly like Borsh in Rust", () => {
    const coder = new anchor.Program<Quantsafe>(idl as Quantsafe, {
      connection: null,
    } as any).coder.types;
    // Mirrors `withdraw_encoding_is_stable` in programs/quantsafe/src/ops.rs.
    const bytes = encodeEnvelope(coder, {
      nextCommitment: Array(32).fill(0xab),
      op: {
        withdraw: {
          asset: { usdc: {} },
          amount: new anchor.BN(5),
          destination: new PublicKey(Buffer.alloc(32, 3)),
        },
      },
    });
    assert.equal(bytes.length, 74);
    assert.equal(
      bytes.toString("hex"),
      "ab".repeat(32) + "00" + "01" + "0500000000000000" + "03".repeat(32)
    );
    const decoded = coder.decode("opEnvelope", bytes);
    assert.equal(decoded.op.withdraw.amount.toNumber(), 5);
  });
});
