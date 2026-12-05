/**
 * End to end tests of the quantsafe program on a local validator.
 *
 * Run with `anchor test --provider.cluster localnet`. The suites share state
 * and run in order: config, vaults, deposits, vault operation mechanics,
 * spend accounts, policy updates, freezing, session keys, guardians, the spend
 * pause, closing a spend account, and handles. Every transaction is built by
 * `send`, which asserts it serializes to at most 1232 bytes, and the compute
 * used by every execute instruction is logged at the end.
 */
import * as anchor from "@coral-xyz/anchor";
import { BN, Program } from "@coral-xyz/anchor";
import {
  ComputeBudgetProgram,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} from "@solana/web3.js";
import {
  MINT_SIZE,
  TOKEN_PROGRAM_ID,
  createAssociatedTokenAccountIdempotentInstruction,
  createInitializeMint2Instruction,
  createMintToInstruction,
  getAccount,
  getAssociatedTokenAddressSync,
  getMinimumBalanceForRentExemptMint,
} from "@solana/spl-token";
import { assert } from "chai";
import { randomBytes } from "crypto";
import idl from "../target/idl/quantsafe.json";
import { Quantsafe } from "../target/types/quantsafe";
import {
  SIG_CHUNK_LEN,
  WotsKeychain,
  encodeEnvelope,
  signatureChunks,
} from "./helpers/wots";

const MAX_TX_SIZE = 1232;
const EXECUTE_CU_LIMIT = 400_000;
const SOL = LAMPORTS_PER_SOL;
const USDC = 1_000_000;
const ZERO_REF = Array(32).fill(0);

// Beta config values.
const BETA = {
  feeBps: 10,
  feeCapSol: new BN(10_000_000),
  feeCapUsdc: new BN(1_000_000),
  vaultCapSol: new BN(50 * SOL),
  vaultCapUsdc: new BN(10_000 * USDC),
};

const sol = (n: number) => new BN(Math.round(n * SOL));
const usdc = (n: number) => new BN(Math.round(n * USDC));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("quantsafe end to end", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = new Program<Quantsafe>(idl as Quantsafe, provider);
  const connection = provider.connection;
  const payer = (provider.wallet as anchor.Wallet).payer;
  const eventParser = new anchor.EventParser(program.programId, program.coder);

  // Actors.
  const admin2 = Keypair.generate();
  const stranger = Keypair.generate();
  const treasury = Keypair.generate();
  const depositor = Keypair.generate();
  const relayer = Keypair.generate(); // stages operations and writes signatures
  const relayer2 = Keypair.generate();
  const guardian = Keypair.generate();
  const guardian2 = Keypair.generate();
  const sessionKey = Keypair.generate();
  const sessionKey2 = Keypair.generate();
  const merchant = Keypair.generate();
  const other = Keypair.generate();
  const withdrawDest = Keypair.generate();

  let mint: PublicKey;
  let treasuryUsdc: PublicKey;
  let depositorUsdc: PublicKey;
  let merchantUsdc: PublicKey;
  let otherUsdc: PublicKey;
  let withdrawDestUsdc: PublicKey;

  const [configPda] = PublicKey.findProgramAddressSync([Buffer.from("config")], program.programId);

  // -------------------------------------------------------------------------
  // Transaction plumbing
  // -------------------------------------------------------------------------

  const txSizes: { label: string; size: number }[] = [];
  const executeCu: { label: string; cu: number }[] = [];
  const landed = new Set<string>();

  /**
   * Signs and sends one transaction. Asserts the serialized size is at most
   * 1232 bytes before sending. Waits for a fresh blockhash when the exact
   * same transaction has already landed.
   */
  async function send(
    label: string,
    ixs: TransactionInstruction[],
    signers: Keypair[] = [],
    feePayer: Keypair = payer
  ): Promise<string> {
    for (let attempt = 0; ; attempt++) {
      const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
      const tx = new Transaction().add(...ixs);
      tx.feePayer = feePayer.publicKey;
      tx.recentBlockhash = blockhash;
      const all = [feePayer, ...signers].filter(
        (k, i, arr) => arr.findIndex((x) => x.publicKey.equals(k.publicKey)) === i
      );
      tx.sign(...all);
      const sigB58 = anchor.utils.bytes.bs58.encode(tx.signature!);
      if (landed.has(sigB58)) {
        if (attempt > 50) throw new Error(`${label}: no fresh blockhash`);
        await sleep(200);
        continue;
      }
      let raw: Buffer;
      try {
        raw = tx.serialize();
      } catch (e: any) {
        throw new Error(`${label}: transaction does not serialize: ${e.message}`);
      }
      assert.isAtMost(raw.length, MAX_TX_SIZE, `${label} is ${raw.length} bytes`);
      txSizes.push({ label, size: raw.length });
      const sig = await connection.sendRawTransaction(raw, {
        preflightCommitment: "confirmed",
      });
      const res = await connection.confirmTransaction(
        { signature: sig, blockhash, lastValidBlockHeight },
        "confirmed"
      );
      if (res.value.err) throw new Error(`${label} failed: ${JSON.stringify(res.value.err)}`);
      landed.add(sig);
      return sig;
    }
  }

  /** Expects a promise to fail with the named program error (or raw log text). */
  async function expectError(p: Promise<unknown>, code: string) {
    let err: any;
    try {
      await p;
    } catch (e) {
      err = e;
    }
    if (!err) assert.fail(`expected ${code}, but the transaction succeeded`);
    const logs: string[] = err.logs ?? err.transactionLogs ?? [];
    const text = [String(err.message), ...logs].join("\n");
    const needle = code.startsWith("raw:") ? code.slice(4) : `Error Code: ${code}.`;
    if (!text.includes(needle)) assert.fail(`expected ${code}, got:\n${text}`);
  }

  async function txInfo(sig: string) {
    for (let i = 0; i < 20; i++) {
      const tx = await connection.getTransaction(sig, {
        commitment: "confirmed",
        maxSupportedTransactionVersion: 0,
      });
      if (tx) return tx;
      await sleep(250);
    }
    throw new Error(`transaction ${sig} not found`);
  }

  async function events(sig: string): Promise<{ name: string; data: any }[]> {
    const tx = await txInfo(sig);
    return [...eventParser.parseLogs(tx.meta!.logMessages ?? [])];
  }

  function findEvent(evs: { name: string; data: any }[], name: string) {
    const e = evs.find((x) => x.name === name);
    assert.ok(e, `event ${name} not found in [${evs.map((x) => x.name).join(", ")}]`);
    return e!.data;
  }

  /** Asserts the operation was consumed without being applied. */
  async function assertSkipped(sig: string, kind: string, reason: string) {
    const evs = await events(sig);
    const ev = findEvent(evs, "vaultOpSkipped");
    assert.deepEqual(ev.kind, { [kind]: {} });
    assert.deepEqual(ev.reason, { [reason]: {} });
    assert.isUndefined(evs.find((e) => e.name === "vaultOpExecuted"));
    for (const name of ["withdrawn", "spendOpened", "spendUnfrozen", "handleChanged", "feeCharged"]) {
      assert.isUndefined(evs.find((e) => e.name === name), `${name} must not be emitted`);
    }
  }

  async function chainTime(): Promise<number> {
    return (await connection.getBlockTime(await connection.getSlot("confirmed")))!;
  }

  const lamports = (k: PublicKey) => connection.getBalance(k, "confirmed");
  const tokenAmount = async (k: PublicKey) =>
    Number((await getAccount(connection, k, "confirmed")).amount);
  const accountExists = async (k: PublicKey) =>
    (await connection.getAccountInfo(k, "confirmed")) !== null;
  async function rent(k: PublicKey) {
    const info = await connection.getAccountInfo(k, "confirmed");
    return connection.getMinimumBalanceForRentExemption(info!.data.length);
  }

  // -------------------------------------------------------------------------
  // Addresses
  // -------------------------------------------------------------------------

  const vaultPda = (id: Buffer) =>
    PublicKey.findProgramAddressSync([Buffer.from("vault"), id], program.programId)[0];
  const spendPda = (vault: PublicKey, index: number) => {
    const idx = Buffer.alloc(4);
    idx.writeUInt32LE(index);
    return PublicKey.findProgramAddressSync(
      [Buffer.from("spend"), vault.toBuffer(), idx],
      program.programId
    )[0];
  };
  const policyPda = (spend: PublicKey) =>
    PublicKey.findProgramAddressSync([Buffer.from("policy"), spend.toBuffer()], program.programId)[0];
  const handlePda = (h: string) =>
    PublicKey.findProgramAddressSync([Buffer.from("handle"), Buffer.from(h)], program.programId)[0];
  const pendingPda = (vault: PublicKey, stager: PublicKey) =>
    PublicKey.findProgramAddressSync(
      [Buffer.from("op"), vault.toBuffer(), stager.toBuffer()],
      program.programId
    )[0];
  const ata = (owner: PublicKey) => getAssociatedTokenAddressSync(mint, owner, true);

  // -------------------------------------------------------------------------
  // Vaults and vault operations
  // -------------------------------------------------------------------------

  interface TestVault {
    id: Buffer;
    pda: PublicKey;
    usdc: PublicKey;
    kc: WotsKeychain;
  }

  function newVault(): TestVault {
    const id = randomBytes(32);
    const pda = vaultPda(id);
    return {
      id,
      pda,
      usdc: getAssociatedTokenAddressSync(mint, pda, true),
      kc: new WotsKeychain(randomBytes(32), pda, program.programId),
    };
  }

  async function vaultNonce(v: TestVault): Promise<number> {
    return (await program.account.vault.fetch(v.pda, "confirmed")).nonce.toNumber();
  }

  interface SignedOp {
    nonce: number;
    payload: Buffer;
    sig: Buffer;
  }

  /** Encodes and signs `op` for the vault's current nonce (or `nonce`). */
  async function signOp(v: TestVault, op: any, nonce?: number): Promise<SignedOp> {
    const n = nonce ?? (await vaultNonce(v));
    const payload = encodeEnvelope(program.coder.types, {
      nextCommitment: [...v.kc.commitment(n + 1)],
      op,
    });
    return { nonce: n, payload, sig: v.kc.sign(n, payload) };
  }

  const stageIx = (v: TestVault, payload: Buffer, stager: Keypair) =>
    program.methods
      .stageOp(payload)
      .accountsPartial({ stager: stager.publicKey, vault: v.pda })
      .instruction();

  const writeSigIx = (v: TestVault, stager: Keypair, chunk: number, data: Buffer) =>
    program.methods
      .writeSignature(chunk, data)
      .accountsPartial({ stager: stager.publicKey, pending: pendingPda(v.pda, stager.publicKey) })
      .instruction();

  async function stage(v: TestVault, payload: Buffer, stager: Keypair = relayer) {
    return send("stage_op", [await stageIx(v, payload, stager)], [stager], stager);
  }

  /**
   * Stages the payload and uploads the signature. When the payload is small
   * enough, `stage_op` and the first chunk share one transaction.
   */
  async function stageAndSign(v: TestVault, s: SignedOp, stager: Keypair = relayer) {
    const [c0, c1] = signatureChunks(s.sig);
    const combined = new Transaction().add(
      await stageIx(v, s.payload, stager),
      await writeSigIx(v, stager, 0, c0)
    );
    combined.feePayer = stager.publicKey;
    combined.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
    combined.sign(stager);
    let fits = false;
    try {
      fits = combined.serialize().length <= MAX_TX_SIZE;
    } catch {
      fits = false;
    }
    if (fits) {
      await send(
        "stage_op + write_signature(0)",
        [await stageIx(v, s.payload, stager), await writeSigIx(v, stager, 0, c0)],
        [stager],
        stager
      );
    } else {
      await stage(v, s.payload, stager);
      await send("write_signature(0)", [await writeSigIx(v, stager, 0, c0)], [stager], stager);
    }
    await send("write_signature(1)", [await writeSigIx(v, stager, 1, c1)], [stager], stager);
  }

  /** Sends an execute instruction with a 400k CU budget and records the CU used. */
  async function execute(label: string, ix: TransactionInstruction, feePayer: Keypair = payer) {
    const sig = await send(
      label,
      [ComputeBudgetProgram.setComputeUnitLimit({ units: EXECUTE_CU_LIMIT }), ix],
      [],
      feePayer
    );
    const info = await txInfo(sig);
    const cu = info.meta!.computeUnitsConsumed ?? 0;
    executeCu.push({ label, cu });
    return sig;
  }

  type ExecBuilder = (stager: PublicKey) => Promise<TransactionInstruction>;

  /** Full vault operation: sign, stage, upload the signature, execute. */
  async function vaultOp(
    v: TestVault,
    label: string,
    op: any,
    build: ExecBuilder,
    stager: Keypair = relayer
  ) {
    const s = await signOp(v, op);
    await stageAndSign(v, s, stager);
    const sig = await execute(label, await build(stager.publicKey));
    const after = await program.account.vault.fetch(v.pda, "confirmed");
    assert.equal(after.nonce.toNumber(), s.nonce + 1);
    assert.equal(Buffer.from(after.commitment).toString("hex"), v.kc.commitment(s.nonce + 1).toString("hex"));
    return sig;
  }

  // Execute instruction builders.

  const execWithdraw =
    (v: TestVault, destination: PublicKey, asset: "sol" | "usdc", destUsdc?: PublicKey): ExecBuilder =>
    (stager) =>
      program.methods
        .executeWithdraw()
        .accountsPartial({
          config: configPda,
          vault: v.pda,
          pending: pendingPda(v.pda, stager),
          stager,
          destination,
          treasury: treasury.publicKey,
          usdcMint: asset === "usdc" ? mint : null,
          vaultUsdc: asset === "usdc" ? v.usdc : null,
          destinationUsdc: asset === "usdc" ? destUsdc ?? ata(destination) : null,
          treasuryUsdc: asset === "usdc" ? treasuryUsdc : null,
          tokenProgram: asset === "usdc" ? TOKEN_PROGRAM_ID : null,
        })
        .instruction();

  const execOpenSpend =
    (v: TestVault, index: number, handle: string | null, rentPayer: PublicKey = payer.publicKey): ExecBuilder =>
    (stager) => {
      const spend = spendPda(v.pda, index);
      return program.methods
        .executeOpenSpend()
        .accountsPartial({
          payer: rentPayer,
          config: configPda,
          vault: v.pda,
          pending: pendingPda(v.pda, stager),
          stager,
          spend,
          policy: policyPda(spend),
          usdcMint: mint,
          spendUsdc: ata(spend),
          handleClaim: handle ? handlePda(handle) : null,
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .instruction();
    };

  const execUpdatePolicy =
    (v: TestVault, spend: PublicKey): ExecBuilder =>
    (stager) =>
      program.methods
        .executeUpdatePolicy()
        .accountsPartial({
          vault: v.pda,
          pending: pendingPda(v.pda, stager),
          stager,
          spend,
          policy: policyPda(spend),
        })
        .instruction();

  const execSpendOp =
    (method: "executeRotateSessionKey" | "executeUnfreezeSpend", v: TestVault, spend: PublicKey): ExecBuilder =>
    (stager) =>
      (program.methods as any)[method]()
        .accountsPartial({ vault: v.pda, pending: pendingPda(v.pda, stager), stager, spend })
        .instruction();

  const execCloseSpend =
    (v: TestVault, spend: PublicKey, handle: string | null): ExecBuilder =>
    (stager) =>
      program.methods
        .executeCloseSpend()
        .accountsPartial({
          config: configPda,
          vault: v.pda,
          pending: pendingPda(v.pda, stager),
          stager,
          spend,
          policy: policyPda(spend),
          usdcMint: mint,
          vaultUsdc: v.usdc,
          spendUsdc: ata(spend),
          handleClaim: handle ? handlePda(handle) : null,
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .instruction();

  const execSetHandle =
    (v: TestVault, current: string | null, next: string | null): ExecBuilder =>
    (stager) =>
      program.methods
        .executeSetHandle()
        .accountsPartial({
          payer: payer.publicKey,
          vault: v.pda,
          pending: pendingPda(v.pda, stager),
          stager,
          currentHandleClaim: current ? handlePda(current) : null,
          newHandleClaim: next ? handlePda(next) : null,
        })
        .instruction();

  const execSetGuardian =
    (v: TestVault): ExecBuilder =>
    (stager) =>
      program.methods
        .executeSetGuardian()
        .accountsPartial({ vault: v.pda, pending: pendingPda(v.pda, stager), stager })
        .instruction();

  async function cancel(v: TestVault, stager: Keypair = relayer) {
    const ix = await program.methods
      .cancelOp()
      .accountsPartial({ stager: stager.publicKey, pending: pendingPda(v.pda, stager.publicKey) })
      .instruction();
    return send("cancel_op", [ix], [stager], stager);
  }

  // -------------------------------------------------------------------------
  // Spend account instructions
  // -------------------------------------------------------------------------

  function spendTransferIx(
    spend: PublicKey,
    key: Keypair,
    asset: "sol" | "usdc",
    amount: BN,
    recipient: PublicKey,
    reference: number[] = [...randomBytes(32)],
    recipientUsdc?: PublicKey
  ) {
    return program.methods
      .spendTransfer(asset === "sol" ? { sol: {} } : { usdc: {} }, amount, reference)
      .accountsPartial({
        sessionKey: key.publicKey,
        config: configPda,
        spend,
        policy: policyPda(spend),
        recipient,
        treasury: treasury.publicKey,
        usdcMint: asset === "usdc" ? mint : null,
        spendUsdc: asset === "usdc" ? ata(spend) : null,
        recipientUsdc: asset === "usdc" ? recipientUsdc ?? ata(recipient) : null,
        treasuryUsdc: asset === "usdc" ? treasuryUsdc : null,
        tokenProgram: asset === "usdc" ? TOKEN_PROGRAM_ID : null,
      })
      .instruction();
  }

  async function spendTransfer(
    spend: PublicKey,
    key: Keypair,
    asset: "sol" | "usdc",
    amount: BN,
    recipient: PublicKey,
    reference?: number[],
    recipientUsdc?: PublicKey
  ) {
    const ix = await spendTransferIx(spend, key, asset, amount, recipient, reference, recipientUsdc);
    return send(`spend_transfer ${asset}`, [ix], [key]);
  }

  async function refill(v: TestVault, spend: PublicKey, asset: "sol" | "usdc", feePayer: Keypair = payer) {
    const ix = await program.methods
      .refill(asset === "sol" ? { sol: {} } : { usdc: {} })
      .accountsPartial({
        config: configPda,
        vault: v.pda,
        spend,
        policy: policyPda(spend),
        usdcMint: asset === "usdc" ? mint : null,
        vaultUsdc: asset === "usdc" ? v.usdc : null,
        spendUsdc: asset === "usdc" ? ata(spend) : null,
        tokenProgram: asset === "usdc" ? TOKEN_PROGRAM_ID : null,
      })
      .instruction();
    return send(`refill ${asset}`, [ix], [], feePayer);
  }

  async function freeze(v: TestVault, spend: PublicKey, authority: Keypair) {
    const ix = await program.methods
      .freezeSpend()
      .accountsPartial({ authority: authority.publicKey, vault: v.pda, spend })
      .instruction();
    return send("freeze_spend", [ix], [authority]);
  }

  async function deposit(v: TestVault, asset: "sol" | "usdc", amount: BN) {
    const ix = await program.methods
      .deposit(asset === "sol" ? { sol: {} } : { usdc: {} }, amount)
      .accountsPartial({
        depositor: depositor.publicKey,
        config: configPda,
        vault: v.pda,
        usdcMint: asset === "usdc" ? mint : null,
        depositorUsdc: asset === "usdc" ? depositorUsdc : null,
        vaultUsdc: asset === "usdc" ? v.usdc : null,
        tokenProgram: asset === "usdc" ? TOKEN_PROGRAM_ID : null,
      })
      .instruction();
    return send(`deposit ${asset}`, [ix], [depositor]);
  }

  // -------------------------------------------------------------------------
  // Admin instructions
  // -------------------------------------------------------------------------

  async function updateConfig(
    over: Partial<typeof BETA> = {},
    signer: Keypair = payer,
    treasuryKey: PublicKey = treasury.publicKey
  ) {
    const c = { ...BETA, ...over };
    const ix = await program.methods
      .updateConfig(treasuryKey, c.feeBps, c.feeCapSol, c.feeCapUsdc, c.vaultCapSol, c.vaultCapUsdc)
      .accountsPartial({ admin: signer.publicKey, config: configPda })
      .instruction();
    return send("update_config", [ix], [signer]);
  }

  async function setPause(deposits: boolean, spend: boolean, signer: Keypair = payer) {
    const ix = await program.methods
      .setPause(deposits, spend)
      .accountsPartial({ admin: signer.publicKey, config: configPda })
      .instruction();
    return send("set_pause", [ix], [signer]);
  }

  // -------------------------------------------------------------------------
  // Policies
  // -------------------------------------------------------------------------

  const limits = (perTx: BN, daily: BN, weekly: BN) => ({ perTx, daily, weekly });
  const refillRule = (targetBalance: BN, maxPerRefill: BN, maxPerDay: BN) => ({
    targetBalance,
    maxPerRefill,
    maxPerDay,
  });
  const OFF = refillRule(new BN(0), new BN(0), new BN(0));

  const agentPolicy = {
    sol: limits(sol(0.2), sol(0.5), new BN(0)),
    usdc: limits(usdc(50), new BN(0), usdc(120)),
    allowlist: [] as PublicKey[],
    refillSol: refillRule(sol(1), sol(0.6), sol(1.5)),
    refillUsdc: refillRule(usdc(200), new BN(0), new BN(0)),
    sessionExpiresAt: new BN(0),
  };

  // Shared state across suites.
  let vaultA: TestVault; // personal vault, handle "alice", guardian
  let vaultB: TestVault; // organisation vault, no handle, no guardian
  let spend0: PublicKey; // agent spend account of vault A
  let activeSessionKey: Keypair = sessionKey;
  let vaultAHandle = "alice";

  before(async () => {
    // Fund actors from the provider wallet.
    const fund = [
      [admin2, 1],
      [stranger, 1],
      [treasury, 0.01],
      [depositor, 20],
      [relayer, 2],
      [relayer2, 1],
      [guardian, 0.1],
      [guardian2, 0.1],
      [sessionKey, 0.1],
      [sessionKey2, 0.1],
      [merchant, 0.01],
      [other, 0.01],
    ] as [Keypair, number][];
    await send(
      "fund actors",
      fund.map(([k, n]) =>
        SystemProgram.transfer({
          fromPubkey: payer.publicKey,
          toPubkey: k.publicKey,
          lamports: Math.round(n * SOL),
        })
      )
    );

    // Mock USDC with 6 decimals.
    const mintKp = Keypair.generate();
    mint = mintKp.publicKey;
    await send(
      "create mint",
      [
        SystemProgram.createAccount({
          fromPubkey: payer.publicKey,
          newAccountPubkey: mint,
          space: MINT_SIZE,
          lamports: await getMinimumBalanceForRentExemptMint(connection),
          programId: TOKEN_PROGRAM_ID,
        }),
        createInitializeMint2Instruction(mint, 6, payer.publicKey, null),
      ],
      [mintKp]
    );
    treasuryUsdc = ata(treasury.publicKey);
    depositorUsdc = ata(depositor.publicKey);
    merchantUsdc = ata(merchant.publicKey);
    otherUsdc = ata(other.publicKey);
    withdrawDestUsdc = ata(withdrawDest.publicKey);
    await send(
      "create token accounts",
      [treasury, depositor, merchant, other, withdrawDest].map((k) =>
        createAssociatedTokenAccountIdempotentInstruction(payer.publicKey, ata(k.publicKey), k.publicKey, mint)
      )
    );
    await send("mint usdc", [createMintToInstruction(mint, depositorUsdc, payer.publicKey, 5_000 * USDC)]);
  });

  // =========================================================================
  describe("config and admin", () => {
    const initIx = (feeBps: number, treasuryKey: PublicKey) =>
      program.methods
        .initConfig(mint, treasuryKey, feeBps, BETA.feeCapSol, BETA.feeCapUsdc, BETA.vaultCapSol, BETA.vaultCapUsdc)
        .accountsPartial({ admin: payer.publicKey })
        .instruction();

    it("rejects a fee above 100 bps and a default treasury", async () => {
      await expectError(send("init_config", [await initIx(101, treasury.publicKey)]), "InvalidFee");
      await expectError(send("init_config", [await initIx(10, PublicKey.default)]), "InvalidConfig");
    });

    it("initialises the config with the beta values", async () => {
      const sig = await send("init_config", [await initIx(BETA.feeBps, treasury.publicKey)]);
      const c = await program.account.config.fetch(configPda, "confirmed");
      assert.ok(c.admin.equals(payer.publicKey));
      assert.isNull(c.pendingAdmin);
      assert.ok(c.usdcMint.equals(mint));
      assert.ok(c.treasury.equals(treasury.publicKey));
      assert.equal(c.feeBps, 10);
      assert.equal(c.feeCapSol.toNumber(), 10_000_000);
      assert.equal(c.feeCapUsdc.toNumber(), 1_000_000);
      assert.equal(c.vaultCapSol.toString(), "50000000000");
      assert.equal(c.vaultCapUsdc.toString(), "10000000000");
      assert.isFalse(c.depositsPaused);
      assert.isFalse(c.spendPaused);
      findEvent(await events(sig), "configInitialized");
    });

    it("rejects config changes from anyone but the admin", async () => {
      await expectError(updateConfig({}, stranger), "NotAdmin");
      await expectError(setPause(true, true, stranger), "NotAdmin");
      await expectError(updateConfig({ feeBps: 101 }), "InvalidFee");
    });

    it("hands the admin role over in two steps and back", async () => {
      const propose = async (from: Keypair, to: PublicKey) =>
        send(
          "propose_admin",
          [
            await program.methods
              .proposeAdmin(to)
              .accountsPartial({ admin: from.publicKey, config: configPda })
              .instruction(),
          ],
          [from]
        );
      const accept = async (who: Keypair) =>
        send(
          "accept_admin",
          [
            await program.methods
              .acceptAdmin()
              .accountsPartial({ newAdmin: who.publicKey, config: configPda })
              .instruction(),
          ],
          [who]
        );

      await expectError(accept(admin2), "NotPendingAdmin");
      await propose(payer, admin2.publicKey);
      let c = await program.account.config.fetch(configPda, "confirmed");
      assert.ok(c.pendingAdmin!.equals(admin2.publicKey));
      assert.ok(c.admin.equals(payer.publicKey));
      await expectError(accept(stranger), "NotPendingAdmin");
      await accept(admin2);
      c = await program.account.config.fetch(configPda, "confirmed");
      assert.ok(c.admin.equals(admin2.publicKey));
      assert.isNull(c.pendingAdmin);
      await expectError(updateConfig({}, payer), "NotAdmin");

      await propose(admin2, payer.publicKey);
      await accept(payer);
      c = await program.account.config.fetch(configPda, "confirmed");
      assert.ok(c.admin.equals(payer.publicKey));
    });
  });

  // =========================================================================
  describe("vault creation", () => {
    const createIx = (
      v: TestVault,
      kind: any,
      handle: string | null,
      guardianKey: PublicKey | null,
      opts: { claim?: PublicKey | null; commitment?: Buffer } = {}
    ) =>
      program.methods
        .createVault(
          [...v.id],
          [...(opts.commitment ?? v.kc.commitment(0))],
          kind,
          handle,
          guardianKey
        )
        .accountsPartial({
          payer: payer.publicKey,
          config: configPda,
          vault: v.pda,
          usdcMint: mint,
          vaultUsdc: v.usdc,
          handleClaim: opts.claim !== undefined ? opts.claim : handle ? handlePda(handle) : null,
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .instruction();

    before(() => {
      vaultA = newVault();
      vaultB = newVault();
    });

    it("creates a personal vault with a handle and a guardian", async () => {
      const sig = await send("create_vault", [
        await createIx(vaultA, { personal: {} }, "alice", guardian.publicKey),
      ]);
      const v = await program.account.vault.fetch(vaultA.pda, "confirmed");
      assert.deepEqual(Buffer.from(v.vaultId), vaultA.id);
      assert.equal(Buffer.from(v.commitment).toString("hex"), vaultA.kc.commitment(0).toString("hex"));
      assert.equal(v.schemeId, 1);
      assert.equal(v.nonce.toNumber(), 0);
      assert.deepEqual(v.kind, { personal: {} });
      assert.equal(v.handle, "alice");
      assert.ok(v.guardian!.equals(guardian.publicKey));
      assert.equal(v.spendCount, 0);
      assert.equal(v.openSpends, 0);

      const claim = await program.account.handleClaim.fetch(handlePda("alice"), "confirmed");
      assert.equal(claim.handle, "alice");
      assert.ok(claim.target.equals(vaultA.pda));
      assert.ok(claim.vault.equals(vaultA.pda));

      const vaultUsdc = await getAccount(connection, vaultA.usdc, "confirmed");
      assert.ok(vaultUsdc.owner.equals(vaultA.pda));
      assert.ok(vaultUsdc.mint.equals(mint));

      const ev = findEvent(await events(sig), "vaultCreated");
      assert.equal(ev.handle, "alice");
    });

    it("creates an organisation vault without a handle or guardian", async () => {
      await send("create_vault", [await createIx(vaultB, { organization: {} }, null, null)]);
      const v = await program.account.vault.fetch(vaultB.pda, "confirmed");
      assert.isNull(v.handle);
      assert.isNull(v.guardian);
    });

    it("rejects taken, invalid and mismatched handles and a zero commitment", async () => {
      const v = newVault();
      await expectError(
        send("create_vault", [await createIx(v, { personal: {} }, "alice", null)]),
        "HandleTaken"
      );
      await expectError(
        send("create_vault", [await createIx(v, { personal: {} }, "Bad", null)]),
        "InvalidHandle"
      );
      await expectError(
        send("create_vault", [await createIx(v, { personal: {} }, "bob", null, { claim: null })]),
        "HandleMismatch"
      );
      await expectError(
        send("create_vault", [await createIx(v, { personal: {} }, "bob", null, { claim: handlePda("carol") })]),
        "HandleMismatch"
      );
      await expectError(
        send("create_vault", [
          await createIx(v, { personal: {} }, null, null, { commitment: Buffer.alloc(32) }),
        ]),
        "InvalidCommitment"
      );
    });
  });

  // =========================================================================
  describe("deposits", () => {
    it("deposits SOL and USDC", async () => {
      const before = await lamports(vaultA.pda);
      const sig = await deposit(vaultA, "sol", sol(5));
      assert.equal((await lamports(vaultA.pda)) - before, 5 * SOL);
      const ev = findEvent(await events(sig), "deposited");
      assert.equal(ev.amount.toNumber(), 5 * SOL);

      await deposit(vaultA, "usdc", usdc(1000));
      assert.equal(await tokenAmount(vaultA.usdc), 1000 * USDC);
      await deposit(vaultB, "sol", sol(2));
      await deposit(vaultB, "usdc", usdc(100));
    });

    it("rejects a zero amount", async () => {
      await expectError(deposit(vaultA, "sol", new BN(0)), "ZeroAmount");
    });

    it("enforces the vault caps", async () => {
      // Vault A holds 5 SOL above rent and 1000 USDC.
      await updateConfig({ vaultCapSol: sol(6), vaultCapUsdc: usdc(1500) });
      await expectError(deposit(vaultA, "sol", sol(1.5)), "VaultCapExceeded");
      await expectError(deposit(vaultA, "usdc", usdc(600)), "VaultCapExceeded");
      await deposit(vaultA, "sol", sol(1));
      await deposit(vaultA, "usdc", usdc(500));
      assert.equal(await tokenAmount(vaultA.usdc), 1500 * USDC);
      assert.equal((await lamports(vaultA.pda)) - (await rent(vaultA.pda)), 6 * SOL);
      await updateConfig();
    });

    it("blocks deposits while deposits are paused", async () => {
      const sig = await setPause(true, false);
      const ev = findEvent(await events(sig), "pauseChanged");
      assert.isTrue(ev.depositsPaused);
      await expectError(deposit(vaultA, "sol", sol(0.1)), "DepositsPaused");
      await expectError(deposit(vaultA, "usdc", usdc(1)), "DepositsPaused");
      await setPause(false, false);
      await deposit(vaultA, "sol", sol(0.1));
    });
  });

  // =========================================================================
  describe("vault operations", () => {
    let lastSigned: SignedOp;

    it("withdraws SOL end to end with a WOTS signature", async () => {
      const op = { withdraw: { asset: { sol: {} }, amount: sol(1), destination: withdrawDest.publicKey } };
      const s = await signOp(vaultA, op);
      lastSigned = s;
      await stageAndSign(vaultA, s);

      const pending = await program.account.pendingOp.fetch(pendingPda(vaultA.pda, relayer.publicKey), "confirmed");
      assert.equal(pending.sigChunks, 3);
      assert.equal(pending.payloadLen, s.payload.length);
      assert.equal(pending.nonce.toNumber(), 0);
      assert.ok(pending.stager.equals(relayer.publicKey));

      const vaultBefore = await lamports(vaultA.pda);
      const treasuryBefore = await lamports(treasury.publicKey);
      const relayerBefore = await lamports(relayer.publicKey);
      const pendingRent = await lamports(pendingPda(vaultA.pda, relayer.publicKey));
      // The provider wallet submits the execute; the relayer staged it.
      const sig = await execute("execute_withdraw sol", await execWithdraw(vaultA, withdrawDest.publicKey, "sol")(relayer.publicKey));

      const fee = 1_000_000; // 10 bps of 1 SOL, under the 0.01 SOL cap
      assert.equal(await lamports(withdrawDest.publicKey), SOL);
      assert.equal((await lamports(treasury.publicKey)) - treasuryBefore, fee);
      assert.equal(vaultBefore - (await lamports(vaultA.pda)), SOL + fee);
      assert.equal((await lamports(relayer.publicKey)) - relayerBefore, pendingRent);
      assert.isFalse(await accountExists(pendingPda(vaultA.pda, relayer.publicKey)));

      const v = await program.account.vault.fetch(vaultA.pda, "confirmed");
      assert.equal(v.nonce.toNumber(), 1);
      assert.equal(Buffer.from(v.commitment).toString("hex"), vaultA.kc.commitment(1).toString("hex"));

      const evs = await events(sig);
      const exec = findEvent(evs, "vaultOpExecuted");
      assert.equal(exec.nonce.toNumber(), 0);
      assert.deepEqual(exec.kind, { withdraw: {} });
      assert.equal(findEvent(evs, "withdrawn").fee.toNumber(), fee);
      assert.equal(findEvent(evs, "feeCharged").amount.toNumber(), fee);

      // Replaying the executed payload: its next commitment is now the current one.
      await expectError(stage(vaultA, s.payload), "InvalidCommitment");
    });

    it("withdraws USDC with the fee on top", async () => {
      const op = {
        withdraw: { asset: { usdc: {} }, amount: usdc(100), destination: withdrawDest.publicKey },
      };
      const vaultBefore = await tokenAmount(vaultA.usdc);
      const treasuryBefore = await tokenAmount(treasuryUsdc);
      await vaultOp(vaultA, "execute_withdraw usdc", op, execWithdraw(vaultA, withdrawDest.publicKey, "usdc"));
      assert.equal(await tokenAmount(withdrawDestUsdc), 100 * USDC);
      assert.equal((await tokenAmount(treasuryUsdc)) - treasuryBefore, 100_000);
      assert.equal(vaultBefore - (await tokenAmount(vaultA.usdc)), 100 * USDC + 100_000);
    });

    it("applies the fee caps to withdrawals", async () => {
      await updateConfig({ feeCapUsdc: new BN(50_000), feeCapSol: new BN(400_000) });
      const treasuryUsdcBefore = await tokenAmount(treasuryUsdc);
      await vaultOp(
        vaultA,
        "execute_withdraw usdc",
        { withdraw: { asset: { usdc: {} }, amount: usdc(100), destination: withdrawDest.publicKey } },
        execWithdraw(vaultA, withdrawDest.publicKey, "usdc")
      );
      assert.equal((await tokenAmount(treasuryUsdc)) - treasuryUsdcBefore, 50_000);

      const treasuryBefore = await lamports(treasury.publicKey);
      await vaultOp(
        vaultA,
        "execute_withdraw sol",
        { withdraw: { asset: { sol: {} }, amount: sol(0.5), destination: withdrawDest.publicKey } },
        execWithdraw(vaultA, withdrawDest.publicKey, "sol")
      );
      assert.equal((await lamports(treasury.publicKey)) - treasuryBefore, 400_000);
      await updateConfig();
    });

    it("consumes a withdrawal the vault can no longer cover without moving funds", async () => {
      // Between staging and execution the vault balance can drop (refills,
      // other withdrawals). The operation is consumed, not rejected, so the
      // published one time signature is retired with its key.
      const vaultBefore = await lamports(vaultA.pda);
      const destBefore = await lamports(withdrawDest.publicKey);
      const treasuryBefore = await lamports(treasury.publicKey);
      const sig = await vaultOp(
        vaultA,
        "execute_withdraw sol (skipped)",
        { withdraw: { asset: { sol: {} }, amount: sol(1000), destination: withdrawDest.publicKey } },
        execWithdraw(vaultA, withdrawDest.publicKey, "sol")
      );
      await assertSkipped(sig, "withdraw", "insufficientFunds");
      assert.equal(await lamports(vaultA.pda), vaultBefore);
      assert.equal(await lamports(withdrawDest.publicKey), destBefore);
      assert.equal(await lamports(treasury.publicKey), treasuryBefore);

      const usdcBefore = await tokenAmount(vaultA.usdc);
      const sig2 = await vaultOp(
        vaultA,
        "execute_withdraw usdc (skipped)",
        { withdraw: { asset: { usdc: {} }, amount: new BN(usdcBefore), destination: withdrawDest.publicKey } },
        execWithdraw(vaultA, withdrawDest.publicKey, "usdc")
      );
      await assertSkipped(sig2, "withdraw", "insufficientFunds");
      assert.equal(await tokenAmount(vaultA.usdc), usdcBefore);

      // The next operation, signed with the next key, executes normally.
      await vaultOp(
        vaultA,
        "execute_withdraw sol",
        { withdraw: { asset: { sol: {} }, amount: sol(0.01), destination: withdrawDest.publicKey } },
        execWithdraw(vaultA, withdrawDest.publicKey, "sol")
      );
      assert.equal((await lamports(withdrawDest.publicKey)) - destBefore, 0.01 * SOL);
    });

    it("rejects a destination other than the signed one and accepts a retry with the right accounts", async () => {
      const op = { withdraw: { asset: { sol: {} }, amount: sol(0.1), destination: withdrawDest.publicKey } };
      const s = await signOp(vaultA, op);
      await stageAndSign(vaultA, s);
      await expectError(
        execute("execute_withdraw sol", await execWithdraw(vaultA, other.publicKey, "sol")(relayer.publicKey)),
        "InvalidDestination"
      );
      await expectError(
        execute(
          "execute_withdraw usdc",
          await execWithdraw(vaultA, withdrawDest.publicKey, "usdc", otherUsdc)(relayer.publicKey)
        ),
        "InvalidDestination"
      );
      await execute("execute_withdraw sol", await execWithdraw(vaultA, withdrawDest.publicKey, "sol")(relayer.publicKey));
      assert.equal(await vaultNonce(vaultA), s.nonce + 1);
    });

    it("rejects a signature once the vault nonce has moved past it", async () => {
      const n = await vaultNonce(vaultA);
      assert.isAbove(n, 1);
      // The exact nonce 0 payload and signature, staged again at the current nonce.
      await stageAndSign(vaultA, lastSigned);
      await expectError(
        execute("execute_withdraw sol", await execWithdraw(vaultA, withdrawDest.publicKey, "sol")(relayer.publicKey)),
        "InvalidVaultSignature"
      );
      await cancel(vaultA);

      // The nonce 0 signature on a fresh payload for the current nonce.
      const payload = encodeEnvelope(program.coder.types, {
        nextCommitment: [...vaultA.kc.commitment(n + 1)],
        op: { withdraw: { asset: { sol: {} }, amount: sol(1), destination: withdrawDest.publicKey } },
      });
      await stageAndSign(vaultA, { nonce: n, payload, sig: lastSigned.sig });
      await expectError(
        execute("execute_withdraw sol", await execWithdraw(vaultA, withdrawDest.publicKey, "sol")(relayer.publicKey)),
        "InvalidVaultSignature"
      );
      await cancel(vaultA);
      assert.equal(await vaultNonce(vaultA), n);
    });

    it("rejects a tampered signature and accepts the chunk once rewritten", async () => {
      const op = { setGuardian: { guardian: guardian.publicKey } };
      const s = await signOp(vaultA, op);
      const [c0, c1] = signatureChunks(s.sig);
      const bad = Buffer.from(c1);
      bad[100] ^= 0x01;
      await stage(vaultA, s.payload);
      await send("write_signature(0)", [await writeSigIx(vaultA, relayer, 0, c0)], [relayer], relayer);
      await send("write_signature(1)", [await writeSigIx(vaultA, relayer, 1, bad)], [relayer], relayer);
      await expectError(execute("execute_set_guardian", await execSetGuardian(vaultA)(relayer.publicKey)), "InvalidVaultSignature");
      await send("write_signature(1)", [await writeSigIx(vaultA, relayer, 1, c1)], [relayer], relayer);
      await execute("execute_set_guardian", await execSetGuardian(vaultA)(relayer.publicKey));
      assert.equal(await vaultNonce(vaultA), s.nonce + 1);
    });

    it("requires both signature chunks and checks chunk index, length and stager", async () => {
      const s = await signOp(vaultA, { setGuardian: { guardian: guardian.publicKey } });
      const [c0, c1] = signatureChunks(s.sig);
      await stage(vaultA, s.payload);
      await expectError(
        send("write_signature", [await writeSigIx(vaultA, relayer, 2, c0)], [relayer], relayer),
        "InvalidSignatureChunk"
      );
      await expectError(
        send("write_signature", [await writeSigIx(vaultA, relayer, 0, c0.subarray(0, SIG_CHUNK_LEN - 1))], [relayer], relayer),
        "InvalidSignatureChunk"
      );
      const foreign = await program.methods
        .writeSignature(0, c0)
        .accountsPartial({ stager: stranger.publicKey, pending: pendingPda(vaultA.pda, relayer.publicKey) })
        .instruction();
      await expectError(send("write_signature", [foreign], [stranger], stranger), "NotStager");

      await send("write_signature(0)", [await writeSigIx(vaultA, relayer, 0, c0)], [relayer], relayer);
      await expectError(
        execute("execute_set_guardian", await execSetGuardian(vaultA)(relayer.publicKey)),
        "SignatureIncomplete"
      );
      await send("write_signature(1)", [await writeSigIx(vaultA, relayer, 1, c1)], [relayer], relayer);

      // The staged kind must match the execute instruction.
      await expectError(
        execute("execute_withdraw sol", await execWithdraw(vaultA, withdrawDest.publicKey, "sol")(relayer.publicKey)),
        "OperationMismatch"
      );
      await execute("execute_set_guardian", await execSetGuardian(vaultA)(relayer.publicKey));
    });

    it("rejects a staged operation once the vault nonce has moved", async () => {
      // relayer2 stages for the current nonce but does not finish.
      const n = await vaultNonce(vaultA);
      const s2 = await signOp(vaultA, { setGuardian: { guardian: guardian.publicKey } }, n);
      await stage(vaultA, s2.payload, relayer2);
      // Meanwhile relayer executes a different operation at the same nonce.
      await vaultOp(
        vaultA,
        "execute_withdraw sol",
        { withdraw: { asset: { sol: {} }, amount: sol(0.01), destination: withdrawDest.publicKey } },
        execWithdraw(vaultA, withdrawDest.publicKey, "sol")
      );
      // Whatever relayer2 uploads, its operation is for a consumed nonce.
      const junk = randomBytes(SIG_CHUNK_LEN);
      await send("write_signature(0)", [await writeSigIx(vaultA, relayer2, 0, junk)], [relayer2], relayer2);
      await send("write_signature(1)", [await writeSigIx(vaultA, relayer2, 1, junk)], [relayer2], relayer2);
      await expectError(
        execute("execute_set_guardian", await execSetGuardian(vaultA)(relayer2.publicKey)),
        "StaleOperation"
      );
      const before = await lamports(relayer2.publicKey);
      const pendingRent = await lamports(pendingPda(vaultA.pda, relayer2.publicKey));
      const sig = await cancel(vaultA, relayer2);
      const fee = (await txInfo(sig)).meta!.fee;
      assert.equal((await lamports(relayer2.publicKey)) - before, pendingRent - fee);
      assert.isFalse(await accountExists(pendingPda(vaultA.pda, relayer2.publicKey)));
      findEvent(await events(sig), "opCancelled");
    });

    it("cancels a staged operation and refuses cancels by others", async () => {
      const s = await signOp(vaultA, { setGuardian: { guardian: guardian.publicKey } });
      await stage(vaultA, s.payload);
      const foreign = await program.methods
        .cancelOp()
        .accountsPartial({ stager: stranger.publicKey, pending: pendingPda(vaultA.pda, relayer.publicKey) })
        .instruction();
      await expectError(send("cancel_op", [foreign], [stranger], stranger), "NotStager");
      // Only one staged operation per stager and vault.
      await expectError(stage(vaultA, s.payload), "raw:already in use");
      await cancel(vaultA);
      assert.isFalse(await accountExists(pendingPda(vaultA.pda, relayer.publicKey)));
    });

    it("validates payloads at staging", async () => {
      const n = await vaultNonce(vaultA);
      const next = [...vaultA.kc.commitment(n + 1)];
      const enc = (op: any, nc: number[] = next) =>
        encodeEnvelope(program.coder.types, { nextCommitment: nc, op });
      await expectError(stage(vaultA, randomBytes(40)), "MalformedOperation");
      await expectError(stage(vaultA, Buffer.concat([enc({ setGuardian: { guardian: null } }), Buffer.from([0])])), "MalformedOperation");
      await expectError(stage(vaultA, Buffer.alloc(641, 1)), "PayloadTooLarge");
      await expectError(
        stage(vaultA, enc({ withdraw: { asset: { sol: {} }, amount: new BN(0), destination: withdrawDest.publicKey } })),
        "ZeroAmount"
      );
      await expectError(stage(vaultA, enc({ setGuardian: { guardian: null } }, Array(32).fill(0))), "InvalidCommitment");
      await expectError(stage(vaultA, enc({ setGuardian: { guardian: PublicKey.default } })), "InvalidGuardian");
      await expectError(stage(vaultA, enc({ setHandle: { handle: "No" } })), "InvalidHandle");
      await expectError(stage(vaultA, enc({ closeSpend: { spendIndex: 0 } })), "SpendIndexMismatch");
      assert.isFalse(await accountExists(pendingPda(vaultA.pda, relayer.publicKey)));
    });
  });

  // =========================================================================
  describe("spend accounts", () => {
    before(() => {
      spend0 = spendPda(vaultA.pda, 0);
    });

    it("rejects invalid policies at staging", async () => {
      const n = await vaultNonce(vaultA);
      const enc = (policy: any, label = "agent") =>
        encodeEnvelope(program.coder.types, {
          nextCommitment: [...vaultA.kc.commitment(n + 1)],
          op: { openSpend: { sessionKey: sessionKey.publicKey, label, handle: null, policy } },
        });
      const nine = Array.from({ length: 9 }, () => Keypair.generate().publicKey);
      await expectError(stage(vaultA, enc({ ...agentPolicy, allowlist: nine })), "InvalidPolicy");
      await expectError(
        stage(vaultA, enc({ ...agentPolicy, sol: limits(sol(1), sol(0.5), new BN(0)) })),
        "InvalidPolicy"
      );
      await expectError(
        stage(vaultA, enc({ ...agentPolicy, usdc: limits(new BN(0), usdc(1), new BN(0)), refillUsdc: OFF })),
        "InvalidPolicy"
      );
      await expectError(
        stage(vaultA, enc({ ...agentPolicy, refillSol: refillRule(sol(1), sol(2), new BN(0)) })),
        "InvalidPolicy"
      );
      await expectError(stage(vaultA, enc(agentPolicy, "")), "InvalidPolicy");
    });

    it("opens an agent spend account with a policy and a handle", async () => {
      const op = {
        openSpend: {
          sessionKey: sessionKey.publicKey,
          label: "research agent",
          handle: "alice-agent",
          policy: agentPolicy,
        },
      };
      const sig = await vaultOp(vaultA, "execute_open_spend", op, execOpenSpend(vaultA, 0, "alice-agent"));

      const s = await program.account.spendAccount.fetch(spend0, "confirmed");
      assert.ok(s.vault.equals(vaultA.pda));
      assert.equal(s.index, 0);
      assert.ok(s.sessionKey.equals(sessionKey.publicKey));
      assert.equal(s.sessionExpiresAt.toNumber(), 0);
      assert.equal(s.label, "research agent");
      assert.equal(s.handle, "alice-agent");
      assert.isFalse(s.frozen);

      const p = await program.account.policy.fetch(policyPda(spend0), "confirmed");
      assert.equal(p.sol.perTx.toString(), sol(0.2).toString());
      assert.equal(p.usdc.weekly.toString(), usdc(120).toString());
      assert.equal(p.refillSol.maxPerDay.toString(), sol(1.5).toString());
      assert.equal(p.allowlist.length, 0);

      const claim = await program.account.handleClaim.fetch(handlePda("alice-agent"), "confirmed");
      assert.ok(claim.target.equals(spend0));
      assert.ok(claim.vault.equals(vaultA.pda));
      assert.ok((await getAccount(connection, ata(spend0), "confirmed")).owner.equals(spend0));

      const v = await program.account.vault.fetch(vaultA.pda, "confirmed");
      assert.equal(v.spendCount, 1);
      assert.equal(v.openSpends, 1);
      const evs = await events(sig);
      assert.equal(findEvent(evs, "spendOpened").label, "research agent");
      assert.equal(findEvent(evs, "handleChanged").newHandle, "alice-agent");
    });

    it("refills SOL up to the target, limited per refill and per day", async () => {
      // Empty spend account: min(1 - 0, 0.6 per refill, 1.5 per day) = 0.6.
      const rentSpend = await rent(spend0);
      const vaultBefore = await lamports(vaultA.pda);
      // Permissionless: a stranger pays for the crank.
      const sig = await refill(vaultA, spend0, "sol", stranger);
      assert.equal((await lamports(spend0)) - rentSpend, 0.6 * SOL);
      assert.equal(vaultBefore - (await lamports(vaultA.pda)), 0.6 * SOL);
      assert.equal(findEvent(await events(sig), "refilled").amount.toNumber(), 0.6 * SOL);
      // Then min(1 - 0.6, 0.6, 1.5 - 0.6) = 0.4, reaching the target.
      await refill(vaultA, spend0, "sol");
      assert.equal((await lamports(spend0)) - rentSpend, SOL);
      await expectError(refill(vaultA, spend0, "sol"), "NothingToRefill");
    });

    it("refills USDC up to the target", async () => {
      await refill(vaultA, spend0, "usdc");
      assert.equal(await tokenAmount(ata(spend0)), 200 * USDC);
      await expectError(refill(vaultA, spend0, "usdc"), "NothingToRefill");
    });

    it("sends SOL within the limits and rejects transfers over them", async () => {
      const ref = [...Buffer.from("x402:pay_01J9ZQ4M2T7Y0000000000".padEnd(32, "\0"))];
      const merchantBefore = await lamports(merchant.publicKey);
      const treasuryBefore = await lamports(treasury.publicKey);
      const sig = await spendTransfer(spend0, sessionKey, "sol", sol(0.2), merchant.publicKey, ref);
      assert.equal((await lamports(merchant.publicKey)) - merchantBefore, 0.2 * SOL);
      assert.equal((await lamports(treasury.publicKey)) - treasuryBefore, 200_000);
      const ev = findEvent(await events(sig), "spendTransfer");
      assert.deepEqual([...ev.reference], ref);
      assert.equal(ev.fee.toNumber(), 200_000);
      assert.ok(ev.recipient.equals(merchant.publicKey));

      await expectError(spendTransfer(spend0, sessionKey, "sol", sol(0.25), merchant.publicKey), "PerTransactionLimit");
      await expectError(spendTransfer(spend0, sessionKey, "sol", new BN(0), merchant.publicKey), "ZeroAmount");
      await expectError(spendTransfer(spend0, stranger, "sol", sol(0.1), merchant.publicKey), "InvalidSessionKey");
      await expectError(spendTransfer(spend0, sessionKey, "sol", sol(0.1), spend0), "InvalidDestination");

      // Fee cap: 10 bps of 0.2 SOL is 200,000 lamports, capped at 100,000.
      await updateConfig({ feeCapSol: new BN(100_000) });
      const t2 = await lamports(treasury.publicKey);
      await spendTransfer(spend0, sessionKey, "sol", sol(0.2), merchant.publicKey);
      assert.equal((await lamports(treasury.publicKey)) - t2, 100_000);
      await updateConfig();

      // 0.4 of the 0.5 SOL daily limit is used.
      await expectError(spendTransfer(spend0, sessionKey, "sol", sol(0.2), merchant.publicKey), "DailyLimit");
      await spendTransfer(spend0, sessionKey, "sol", sol(0.1), other.publicKey);
      const p = await program.account.policy.fetch(policyPda(spend0), "confirmed");
      assert.equal(p.daySpent[0].toString(), sol(0.5).toString());
      assert.equal(p.weekSpent[0].toString(), sol(0.5).toString());
    });

    it("sends USDC within the limits, with fees and fee caps", async () => {
      const treasuryBefore = await tokenAmount(treasuryUsdc);
      await spendTransfer(spend0, sessionKey, "usdc", usdc(50), merchant.publicKey);
      assert.equal(await tokenAmount(merchantUsdc), 50 * USDC);
      assert.equal((await tokenAmount(treasuryUsdc)) - treasuryBefore, 50_000);
      await expectError(spendTransfer(spend0, sessionKey, "usdc", usdc(51), merchant.publicKey), "PerTransactionLimit");

      // Fee cap below the raw fee.
      await updateConfig({ feeCapUsdc: new BN(20_000) });
      const t2 = await tokenAmount(treasuryUsdc);
      const sig2 = await spendTransfer(spend0, sessionKey, "usdc", usdc(50), merchant.publicKey);
      assert.equal((await tokenAmount(treasuryUsdc)) - t2, 20_000);
      assert.equal(findEvent(await events(sig2), "feeCharged").amount.toNumber(), 20_000);

      // 100 of the 120 USDC weekly limit is used; there is no daily limit.
      await expectError(spendTransfer(spend0, sessionKey, "usdc", usdc(30), merchant.publicKey), "WeeklyLimit");

      // With a zero fee rate nothing goes to the treasury and no fee event is emitted.
      await updateConfig({ feeBps: 0 });
      const t3 = await tokenAmount(treasuryUsdc);
      const sig3 = await spendTransfer(spend0, sessionKey, "usdc", usdc(20), merchant.publicKey);
      assert.equal(await tokenAmount(treasuryUsdc), t3);
      const evs = await events(sig3);
      assert.isUndefined(evs.find((e) => e.name === "feeCharged"));
      assert.equal(findEvent(evs, "spendTransfer").fee.toNumber(), 0);
      await updateConfig();

      assert.equal(await tokenAmount(ata(spend0)), 200 * USDC - 120 * USDC - 50_000 - 20_000);
    });

    it("stops refilling once the daily refill cap is reached", async () => {
      // Balance is 1 SOL minus 0.5 sent and 0.0004 in fees. The target gap is
      // 0.5004, but only 0.5 of the 1.5 SOL daily refill cap is left.
      const rentSpend = await rent(spend0);
      const balance = (await lamports(spend0)) - rentSpend;
      assert.equal(balance, SOL - 0.5 * SOL - 400_000);
      await refill(vaultA, spend0, "sol");
      assert.equal((await lamports(spend0)) - rentSpend, balance + 0.5 * SOL);
      const p = await program.account.policy.fetch(policyPda(spend0), "confirmed");
      assert.equal(p.refilledToday[0].toString(), sol(1.5).toString());
      await expectError(refill(vaultA, spend0, "sol"), "NothingToRefill");
    });
  });

  // =========================================================================
  describe("policy updates", () => {
    it("applies an allowlist and new limits, keeping the window counters", async () => {
      const before = await program.account.policy.fetch(policyPda(spend0), "confirmed");
      const policy = {
        ...agentPolicy,
        sol: limits(sol(2), new BN(0), new BN(0)),
        usdc: limits(usdc(50), new BN(0), new BN(0)),
        allowlist: [merchant.publicKey],
      };
      const sig = await vaultOp(
        vaultA,
        "execute_update_policy",
        { updatePolicy: { spendIndex: 0, policy } },
        execUpdatePolicy(vaultA, spend0)
      );
      findEvent(await events(sig), "policyUpdated");
      const after = await program.account.policy.fetch(policyPda(spend0), "confirmed");
      assert.equal(after.sol.perTx.toString(), sol(2).toString());
      assert.equal(after.allowlist.length, 1);
      assert.deepEqual(after.daySpent.map(String), before.daySpent.map(String));
      assert.deepEqual(after.weekSpent.map(String), before.weekSpent.map(String));
      assert.deepEqual(after.refilledToday.map(String), before.refilledToday.map(String));
      assert.equal(after.dayStart.toString(), before.dayStart.toString());
    });

    it("enforces the allowlist for SOL and USDC", async () => {
      await expectError(spendTransfer(spend0, sessionKey, "sol", sol(0.1), other.publicKey), "RecipientNotAllowed");
      await expectError(spendTransfer(spend0, sessionKey, "usdc", usdc(1), other.publicKey), "RecipientNotAllowed");
      // The USDC recipient is the owner of the destination token account.
      await expectError(
        spendTransfer(spend0, sessionKey, "usdc", usdc(1), merchant.publicKey, undefined, otherUsdc),
        "InvalidDestination"
      );
      await spendTransfer(spend0, sessionKey, "sol", sol(0.3), merchant.publicKey);
      await spendTransfer(spend0, sessionKey, "usdc", usdc(5), merchant.publicKey);
    });

    it("rejects a transfer larger than the balance", async () => {
      await expectError(spendTransfer(spend0, sessionKey, "sol", sol(1.5), merchant.publicKey), "InsufficientFunds");
    });

    it("disables an asset and its refills", async () => {
      const policy = {
        ...agentPolicy,
        sol: limits(sol(2), new BN(0), new BN(0)),
        usdc: limits(new BN(0), new BN(0), new BN(0)),
        refillUsdc: OFF,
        allowlist: [merchant.publicKey],
      };
      await vaultOp(vaultA, "execute_update_policy", { updatePolicy: { spendIndex: 0, policy } }, execUpdatePolicy(vaultA, spend0));
      await expectError(spendTransfer(spend0, sessionKey, "usdc", usdc(1), merchant.publicKey), "AssetNotAllowed");
      await expectError(refill(vaultA, spend0, "usdc"), "RefillDisabled");
    });
  });

  // =========================================================================
  describe("freezing", () => {
    it("lets the guardian freeze and only a vault operation unfreeze", async () => {
      await expectError(freeze(vaultA, spend0, stranger), "NotAllowedToFreeze");
      const sig = await freeze(vaultA, spend0, guardian);
      assert.ok(findEvent(await events(sig), "spendFrozen").by.equals(guardian.publicKey));
      assert.isTrue((await program.account.spendAccount.fetch(spend0, "confirmed")).frozen);
      await expectError(freeze(vaultA, spend0, guardian), "AlreadyFrozen");
      await expectError(spendTransfer(spend0, sessionKey, "sol", sol(0.01), merchant.publicKey), "SpendFrozen");
      await expectError(refill(vaultA, spend0, "sol"), "SpendFrozen");

      await vaultOp(vaultA, "execute_unfreeze_spend", { unfreezeSpend: { spendIndex: 0 } }, execSpendOp("executeUnfreezeSpend", vaultA, spend0));
      assert.isFalse((await program.account.spendAccount.fetch(spend0, "confirmed")).frozen);
      await spendTransfer(spend0, sessionKey, "sol", sol(0.01), merchant.publicKey);
    });

    it("lets the session key freeze its own spend account", async () => {
      await freeze(vaultA, spend0, sessionKey);
      await expectError(spendTransfer(spend0, sessionKey, "sol", sol(0.01), merchant.publicKey), "SpendFrozen");
      await vaultOp(vaultA, "execute_unfreeze_spend", { unfreezeSpend: { spendIndex: 0 } }, execSpendOp("executeUnfreezeSpend", vaultA, spend0));
    });

    it("consumes an unfreeze of a spend account that is not frozen without changing it", async () => {
      const n = await vaultNonce(vaultA);
      const sig = await vaultOp(
        vaultA,
        "execute_unfreeze_spend (skipped)",
        { unfreezeSpend: { spendIndex: 0 } },
        execSpendOp("executeUnfreezeSpend", vaultA, spend0)
      );
      await assertSkipped(sig, "unfreezeSpend", "notFrozen");
      assert.equal(await vaultNonce(vaultA), n + 1);
      assert.isFalse((await program.account.spendAccount.fetch(spend0, "confirmed")).frozen);
      // The next key works: freeze, then unfreeze with the following operation.
      await freeze(vaultA, spend0, sessionKey);
      await vaultOp(vaultA, "execute_unfreeze_spend", { unfreezeSpend: { spendIndex: 0 } }, execSpendOp("executeUnfreezeSpend", vaultA, spend0));
      assert.isFalse((await program.account.spendAccount.fetch(spend0, "confirmed")).frozen);
    });
  });

  // =========================================================================
  describe("session keys", () => {
    it("rotates to an expired session key and blocks it", async () => {
      // Expiry 1 is long past on any clock.
      const op = { rotateSessionKey: { spendIndex: 0, sessionKey: sessionKey2.publicKey, sessionExpiresAt: new BN(1) } };
      const sig = await vaultOp(vaultA, "execute_rotate_session_key", op, execSpendOp("executeRotateSessionKey", vaultA, spend0));
      assert.ok(findEvent(await events(sig), "sessionKeyRotated").sessionKey.equals(sessionKey2.publicKey));
      await expectError(spendTransfer(spend0, sessionKey, "sol", sol(0.01), merchant.publicKey), "InvalidSessionKey");
      await expectError(spendTransfer(spend0, sessionKey2, "sol", sol(0.01), merchant.publicKey), "SessionExpired");
      await expectError(refill(vaultA, spend0, "sol"), "SessionExpired");
    });

    it("renews the session with a future expiry", async () => {
      const expires = (await chainTime()) + 86_400;
      const op = { rotateSessionKey: { spendIndex: 0, sessionKey: sessionKey2.publicKey, sessionExpiresAt: new BN(expires) } };
      await vaultOp(vaultA, "execute_rotate_session_key", op, execSpendOp("executeRotateSessionKey", vaultA, spend0));
      const s = await program.account.spendAccount.fetch(spend0, "confirmed");
      assert.equal(s.sessionExpiresAt.toNumber(), expires);
      activeSessionKey = sessionKey2;
      await spendTransfer(spend0, sessionKey2, "sol", sol(0.01), merchant.publicKey);
    });

    it("rejects an index that does not match the spend account", async () => {
      // Stage time knows spend_count, so a missing index never gets a signature.
      const op = { rotateSessionKey: { spendIndex: 5, sessionKey: sessionKey2.publicKey, sessionExpiresAt: new BN(0) } };
      const s = await signOp(vaultA, op);
      await expectError(stage(vaultA, s.payload), "SpendIndexMismatch");
    });
  });

  // =========================================================================
  describe("guardians", () => {
    it("replaces the guardian", async () => {
      const sig = await vaultOp(vaultA, "execute_set_guardian", { setGuardian: { guardian: guardian2.publicKey } }, execSetGuardian(vaultA));
      const ev = findEvent(await events(sig), "guardianChanged");
      assert.ok(ev.oldGuardian.equals(guardian.publicKey));
      assert.ok(ev.newGuardian.equals(guardian2.publicKey));
      await expectError(freeze(vaultA, spend0, guardian), "NotAllowedToFreeze");
      await freeze(vaultA, spend0, guardian2);
      await vaultOp(vaultA, "execute_unfreeze_spend", { unfreezeSpend: { spendIndex: 0 } }, execSpendOp("executeUnfreezeSpend", vaultA, spend0));
    });

    it("removes the guardian", async () => {
      await vaultOp(vaultA, "execute_set_guardian", { setGuardian: { guardian: null } }, execSetGuardian(vaultA));
      assert.isNull((await program.account.vault.fetch(vaultA.pda, "confirmed")).guardian);
      await expectError(freeze(vaultA, spend0, guardian2), "NotAllowedToFreeze");
    });
  });

  // =========================================================================
  describe("spend pause and closing a spend account", () => {
    it("blocks spend transfers and refills but not freezes or withdrawals", async () => {
      await setPause(false, true);
      await expectError(spendTransfer(spend0, activeSessionKey, "sol", sol(0.01), merchant.publicKey), "SpendPaused");
      await expectError(refill(vaultA, spend0, "sol"), "SpendPaused");
      // Deposits are a separate flag.
      await deposit(vaultA, "sol", sol(0.1));
      await freeze(vaultA, spend0, activeSessionKey);
      const destBefore = await lamports(withdrawDest.publicKey);
      await vaultOp(
        vaultA,
        "execute_withdraw sol",
        { withdraw: { asset: { sol: {} }, amount: sol(0.25), destination: withdrawDest.publicKey } },
        execWithdraw(vaultA, withdrawDest.publicKey, "sol")
      );
      assert.equal((await lamports(withdrawDest.publicKey)) - destBefore, 0.25 * SOL);
    });

    it("closes a frozen spend account while paused and sweeps everything to the vault", async () => {
      const spendLamports = await lamports(spend0);
      const policyLamports = await lamports(policyPda(spend0));
      const ataLamports = await lamports(ata(spend0));
      const claimLamports = await lamports(handlePda("alice-agent"));
      const spendUsdc = await tokenAmount(ata(spend0));
      const spendRent = await rent(spend0);
      assert.isAbove(spendUsdc, 0);
      const vaultLamports = await lamports(vaultA.pda);
      const vaultUsdc = await tokenAmount(vaultA.usdc);

      const sig = await vaultOp(vaultA, "execute_close_spend", { closeSpend: { spendIndex: 0 } }, execCloseSpend(vaultA, spend0, "alice-agent"));

      for (const k of [spend0, policyPda(spend0), ata(spend0), handlePda("alice-agent")]) {
        assert.isFalse(await accountExists(k), `${k.toBase58()} should be closed`);
      }
      assert.equal(await tokenAmount(vaultA.usdc), vaultUsdc + spendUsdc);
      assert.equal(
        (await lamports(vaultA.pda)) - vaultLamports,
        spendLamports + policyLamports + ataLamports + claimLamports
      );
      const v = await program.account.vault.fetch(vaultA.pda, "confirmed");
      assert.equal(v.openSpends, 0);
      assert.equal(v.spendCount, 1);
      const ev = findEvent(await events(sig), "spendClosed");
      assert.equal(ev.usdcSwept.toNumber(), spendUsdc);
      assert.equal(ev.solSwept.toNumber(), spendLamports - spendRent);
      await setPause(false, false);
    });

    it("opens the next spend account at a new index", async () => {
      const op = {
        openSpend: {
          sessionKey: sessionKey.publicKey,
          label: "groceries",
          handle: null,
          policy: { ...agentPolicy, refillUsdc: OFF, usdc: limits(usdc(20), usdc(60), usdc(200)) },
        },
      };
      await vaultOp(vaultA, "execute_open_spend", op, execOpenSpend(vaultA, 1, null));
      const s = await program.account.spendAccount.fetch(spendPda(vaultA.pda, 1), "confirmed");
      assert.equal(s.index, 1);
      assert.isNull(s.handle);
      const v = await program.account.vault.fetch(vaultA.pda, "confirmed");
      assert.equal(v.spendCount, 2);
      assert.equal(v.openSpends, 1);
    });
  });

  // =========================================================================
  describe("handles", () => {
    it("moves the vault handle and releases the old claim", async () => {
      const sig = await vaultOp(vaultA, "execute_set_handle", { setHandle: { handle: "alice-main" } }, execSetHandle(vaultA, "alice", "alice-main"));
      vaultAHandle = "alice-main";
      assert.isFalse(await accountExists(handlePda("alice")));
      const claim = await program.account.handleClaim.fetch(handlePda("alice-main"), "confirmed");
      assert.ok(claim.target.equals(vaultA.pda));
      assert.equal((await program.account.vault.fetch(vaultA.pda, "confirmed")).handle, "alice-main");
      const ev = findEvent(await events(sig), "handleChanged");
      assert.equal(ev.oldHandle, "alice");
      assert.equal(ev.newHandle, "alice-main");
    });

    it("consumes a handle change to a taken handle without changing anything", async () => {
      const sig = await vaultOp(
        vaultB,
        "execute_set_handle (skipped)",
        { setHandle: { handle: "alice-main" } },
        execSetHandle(vaultB, null, "alice-main")
      );
      await assertSkipped(sig, "setHandle", "handleTaken");
      assert.isNull((await program.account.vault.fetch(vaultB.pda, "confirmed")).handle);
      const claim = await program.account.handleClaim.fetch(handlePda("alice-main"), "confirmed");
      assert.ok(claim.target.equals(vaultA.pda));
    });

    it("consumes a spend account opening with a taken handle and opens nothing", async () => {
      const spend = spendPda(vaultB.pda, 0);
      const op = {
        openSpend: { sessionKey: sessionKey.publicKey, label: "ops", handle: "alice-main", policy: agentPolicy },
      };
      // relayer2 submits and pays rent here, so its balance shows the refund.
      const s = await signOp(vaultB, op);
      await stageAndSign(vaultB, s);
      const before = await lamports(relayer2.publicKey);
      const sig = await execute(
        "execute_open_spend (skipped)",
        await execOpenSpend(vaultB, 0, "alice-main", relayer2.publicKey)(relayer.publicKey),
        relayer2
      );
      assert.equal(await vaultNonce(vaultB), s.nonce + 1);
      await assertSkipped(sig, "openSpend", "handleTaken");
      for (const k of [spend, policyPda(spend), ata(spend)]) {
        assert.isFalse(await accountExists(k), `${k.toBase58()} should not exist`);
      }
      // Rent for the accounts created and closed again went back to the payer.
      const fee = (await txInfo(sig)).meta!.fee;
      assert.equal(before - (await lamports(relayer2.publicKey)), fee);
      const v = await program.account.vault.fetch(vaultB.pda, "confirmed");
      assert.equal(v.spendCount, 0);
      assert.equal(v.openSpends, 0);

      // The next operation, with the next key, opens spend account 0.
      const op2 = { openSpend: { sessionKey: sessionKey.publicKey, label: "ops", handle: null, policy: agentPolicy } };
      await vaultOp(vaultB, "execute_open_spend", op2, execOpenSpend(vaultB, 0, null));
      assert.equal((await program.account.spendAccount.fetch(spend, "confirmed")).label, "ops");
      assert.equal((await program.account.vault.fetch(vaultB.pda, "confirmed")).spendCount, 1);
    });

    it("lets another vault claim a released handle", async () => {
      await vaultOp(vaultB, "execute_set_handle", { setHandle: { handle: "alice" } }, execSetHandle(vaultB, null, "alice"));
      const claim = await program.account.handleClaim.fetch(handlePda("alice"), "confirmed");
      assert.ok(claim.target.equals(vaultB.pda));
    });

    it("releases a handle, retrying after a missing claim account", async () => {
      const s = await signOp(vaultB, { setHandle: { handle: null } });
      await stageAndSign(vaultB, s);
      await expectError(execute("execute_set_handle", await execSetHandle(vaultB, null, null)(relayer.publicKey)), "HandleMismatch");
      const vaultBefore = await lamports(vaultB.pda);
      const claimLamports = await lamports(handlePda("alice"));
      await execute("execute_set_handle", await execSetHandle(vaultB, "alice", null)(relayer.publicKey));
      assert.isFalse(await accountExists(handlePda("alice")));
      assert.equal((await lamports(vaultB.pda)) - vaultBefore, claimLamports);
      assert.isNull((await program.account.vault.fetch(vaultB.pda, "confirmed")).handle);
    });

  });

  // =========================================================================
  describe("emptying a vault", () => {
    it("withdraws the whole USDC balance of a vault", async () => {
      // Vault B: withdraw all USDC (amount plus fee must fit the balance).
      const bal = await tokenAmount(vaultB.usdc);
      const amount = Math.floor((bal * 10_000) / 10_010);
      await vaultOp(
        vaultB,
        "execute_withdraw usdc",
        { withdraw: { asset: { usdc: {} }, amount: new BN(amount), destination: withdrawDest.publicKey } },
        execWithdraw(vaultB, withdrawDest.publicKey, "usdc")
      );
      assert.isAtMost(await tokenAmount(vaultB.usdc), 1);
      assert.equal((await program.account.vault.fetch(vaultA.pda, "confirmed")).handle, vaultAHandle);
    });
  });

  // =========================================================================
  after(() => {
    const max = txSizes.reduce((m, t) => (t.size > m.size ? t : m), { label: "", size: 0 });
    console.log(`\n    transactions built: ${txSizes.length}, largest: ${max.size} bytes (${max.label})`);
    const byLabel = new Map<string, number[]>();
    for (const { label, cu } of executeCu) {
      byLabel.set(label, [...(byLabel.get(label) ?? []), cu]);
    }
    console.log("    compute units used by execute instructions (including the budget instruction):");
    for (const [label, cus] of [...byLabel.entries()].sort()) {
      console.log(`      ${label.padEnd(28)} min ${Math.min(...cus)}  max ${Math.max(...cus)}  runs ${cus.length}`);
    }
  });

  describe("transaction limits", () => {
    it("kept every transaction within 1232 bytes and every execute within its compute budget", () => {
      assert.isAbove(txSizes.length, 0);
      for (const t of txSizes) assert.isAtMost(t.size, MAX_TX_SIZE, t.label);
      assert.isAbove(executeCu.length, 0);
      for (const e of executeCu) assert.isBelow(e.cu, EXECUTE_CU_LIMIT, e.label);
    });
  });
});
