/**
 * Seeds a fresh test deployment of the quantsafe program with realistic
 * activity:
 *
 *   1. a mock USDC mint (6 decimals) and the program config with beta values
 *   2. two vaults with handles: a personal vault and an organisation vault
 *   3. SOL and USDC deposits into both
 *   4. a USDC withdrawal from the personal vault, signed with a Winternitz
 *      one time signature (stage, two signature chunks, execute)
 *   5. an agent spend account on the organisation vault with a policy and
 *      automatic refills
 *   6. SOL and USDC refills, then several USDC spend transfers that carry
 *      x402 style payment references
 *   7. a guardian freeze and a signed unfreeze
 *   8. a signed policy update
 *
 * Usage: node scripts/seed/seed.js
 *   RPC_URL        RPC endpoint (defaults to Solana's public test cluster)
 *   DEPLOY_WALLET  deployer keypair path (default deploy-wallet.json in the
 *                  workspace root; it pays for
 *   everything, becomes the config admin and relays every vault operation)
 *   and target/idl/quantsafe.json from `anchor build`.
 *
 * Progress lives in scripts/seed/.seed-state-v2.json (gitignored). It holds
 * the generated keypairs, the vault seeds and every finished step. If a run
 * fails, start it again: finished steps are skipped. Each vault operation
 * stores its exact payload before signing, so a resumed run signs the same
 * message again and never uses a one time key for two different messages.
 * The state file contains secret keys and vault seeds; keep it private.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const anchor = require("@coral-xyz/anchor");
const {
  ComputeBudgetProgram,
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
  Transaction,
} = require("@solana/web3.js");
const {
  MINT_SIZE,
  TOKEN_PROGRAM_ID,
  createAssociatedTokenAccountIdempotentInstruction,
  createInitializeMint2Instruction,
  createMintToInstruction,
  getAssociatedTokenAddressSync,
  getMinimumBalanceForRentExemptMint,
} = require("@solana/spl-token");

const { BN } = anchor;
const RPC = process.env.RPC_URL || "https://api.devnet.solana.com";
const ROOT = path.join(__dirname, "..", "..");
const STATE_FILE = path.join(__dirname, ".seed-state-v2.json");
const WALLET_FILE =
  process.env.DEPLOY_WALLET ||
  ["deploy-wallet.json", "deploy-wallet-devnet.json"]
    .map((f) => path.join(ROOT, f))
    .find((f) => fs.existsSync(f)) ||
  path.join(ROOT, "deploy-wallet.json");
const IDL_FILE = path.join(ROOT, "target", "idl", "quantsafe.json");

const MAX_TX_SIZE = 1232;
const EXECUTE_CU_LIMIT = 400_000;
const SOL = LAMPORTS_PER_SOL;
const USDC = 1_000_000;
const sol = (n) => new BN(Math.round(n * SOL));
const usdc = (n) => new BN(Math.round(n * USDC));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Beta config values.
const BETA = {
  feeBps: 10,
  feeCapSol: new BN(10_000_000),
  feeCapUsdc: new BN(1_000_000),
  vaultCapSol: new BN(50_000_000_000),
  vaultCapUsdc: new BN(10_000_000_000),
};

// ---------------------------------------------------------------------------
// Winternitz scheme 1 (WOTS-SHA256-N24-W16), identical to
// programs/quantsafe/src/wots.rs and tests/helpers/wots.ts
// ---------------------------------------------------------------------------

const N = 24;
const STEPS = 15;
const CHAINS = 67;
const CHUNK = (CHAINS * N) / 2;

const sha256 = (...parts) => {
  const h = crypto.createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};
const u64le = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};

function chain(vault, nonce, index, start, steps, value) {
  const buf = Buffer.alloc(70);
  Buffer.from("QSW1").copy(buf, 0);
  vault.toBuffer().copy(buf, 4);
  u64le(nonce).copy(buf, 36);
  buf[44] = index;
  let x = Buffer.from(value);
  for (let s = start; s < start + steps; s++) {
    buf[45] = s;
    x.copy(buf, 46);
    x = sha256(buf).subarray(0, N);
  }
  return x;
}

const secretKey = (seed, nonce, i) =>
  sha256(Buffer.from("QSSK"), seed, u64le(nonce), Buffer.from([i])).subarray(0, N);

function commitment(seed, vault, nonce) {
  const pks = [];
  for (let i = 0; i < CHAINS; i++) pks.push(chain(vault, nonce, i, 0, STEPS, secretKey(seed, nonce, i)));
  return sha256(Buffer.from("QSPK"), ...pks);
}

const opDigest = (programId, vault, nonce, payload) =>
  sha256(Buffer.from("QSOP"), programId.toBuffer(), vault.toBuffer(), u64le(nonce), sha256(payload));

function digits(digest) {
  const out = [];
  let checksum = 0;
  for (const byte of digest) {
    out.push(byte >> 4, byte & 15);
    checksum += STEPS - (byte >> 4) + (STEPS - (byte & 15));
  }
  out.push((checksum >> 8) & 15, (checksum >> 4) & 15, checksum & 15);
  return out;
}

function sign(seed, vault, nonce, digest) {
  const d = digits(digest);
  const parts = [];
  for (let i = 0; i < CHAINS; i++) parts.push(chain(vault, nonce, i, 0, d[i], secretKey(seed, nonce, i)));
  return Buffer.concat(parts);
}

/** Refuses to run if this implementation disagrees with the program's test vector. */
function selfCheck(programId) {
  const vault = new PublicKey(Buffer.alloc(32, 1));
  const seed = Buffer.alloc(32, 7);
  const c = commitment(seed, vault, 0).toString("hex");
  const d = opDigest(programId, vault, 0, Buffer.from("quantsafe")).toString("hex");
  if (
    c !== "ebd46d0c54d61798d8a0b03d866d1c357d7af468794a55975db9bd536898a2d2" ||
    d !== "90c4a9ebc2458491500f5343a6c11b02eebae34e479dd17f13ec31a7b4ced898"
  ) {
    throw new Error("WOTS self check failed; the client does not match the program");
  }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

const ACTORS = [
  "treasury",
  "maya", // owner of the personal vault
  "atlasOps", // operator of the organisation vault
  "guardian", // may freeze the organisation vault's spend accounts
  "agentSession", // session key of the research agent
  "vendorSearch", // x402 merchants the agent pays
  "vendorInference",
  "vendorData",
];

function loadState() {
  if (fs.existsSync(STATE_FILE)) return JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
  const actors = {};
  for (const name of ACTORS) actors[name] = Array.from(Keypair.generate().secretKey);
  return {
    version: 2,
    actors,
    mint: Array.from(Keypair.generate().secretKey),
    vaults: {
      maya: { id: crypto.randomBytes(32).toString("hex"), seed: crypto.randomBytes(32).toString("hex") },
      atlas: { id: crypto.randomBytes(32).toString("hex"), seed: crypto.randomBytes(32).toString("hex") },
    },
    handles: null,
    ops: {},
    done: {},
  };
}

function saveState(state) {
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), { mode: 0o600 });
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main() {
  const idl = JSON.parse(fs.readFileSync(IDL_FILE, "utf8"));
  const deployer = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(WALLET_FILE, "utf8"))));
  const connection = new Connection(RPC, "confirmed");
  const provider = new anchor.AnchorProvider(connection, new anchor.Wallet(deployer), {
    commitment: "confirmed",
  });
  const program = new anchor.Program(idl, provider);
  const programId = program.programId;
  selfCheck(programId);

  const state = loadState();
  saveState(state);
  const kp = (name) => Keypair.fromSecretKey(Uint8Array.from(state.actors[name]));
  const a = Object.fromEntries(ACTORS.map((n) => [n, kp(n)]));
  const mintKp = Keypair.fromSecretKey(Uint8Array.from(state.mint));
  const mint = mintKp.publicKey;
  const ata = (owner) => getAssociatedTokenAddressSync(mint, owner, true);

  const pda = (...seeds) => PublicKey.findProgramAddressSync(seeds, programId)[0];
  const configPda = pda(Buffer.from("config"));
  const handlePda = (h) => pda(Buffer.from("handle"), Buffer.from(h));
  const pendingPda = (vault) => pda(Buffer.from("op"), vault.toBuffer(), deployer.publicKey.toBuffer());
  const spendPda = (vault, index) => {
    const idx = Buffer.alloc(4);
    idx.writeUInt32LE(index);
    return pda(Buffer.from("spend"), vault.toBuffer(), idx);
  };
  const policyPda = (spend) => pda(Buffer.from("policy"), spend.toBuffer());

  const vaults = {};
  for (const [name, v] of Object.entries(state.vaults)) {
    const id = Buffer.from(v.id, "hex");
    const address = pda(Buffer.from("vault"), id);
    vaults[name] = { name, id, address, seed: Buffer.from(v.seed, "hex"), usdc: ata(address) };
  }

  console.log(`RPC        ${RPC}`);
  console.log(`program    ${programId.toBase58()}`);
  console.log(`deployer   ${deployer.publicKey.toBase58()}`);
  console.log(`state      ${STATE_FILE}`);

  // Pick handles once. Add a short suffix when a name is already taken.
  if (!state.handles) {
    const suffix = crypto.randomBytes(2).toString("hex");
    const pick = async (base) => ((await connection.getAccountInfo(handlePda(base))) ? `${base}-${suffix}` : base);
    state.handles = {
      maya: await pick("maya"),
      atlas: await pick("atlas-labs"),
      agent: await pick("atlas-research"),
    };
    saveState(state);
  }
  console.log(`handles    ${Object.values(state.handles).join(", ")}`);

  // -------------------------------------------------------------------------
  // Transaction helpers
  // -------------------------------------------------------------------------

  async function send(label, ixs, signers = []) {
    for (let attempt = 1; ; attempt++) {
      try {
        const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
        const tx = new Transaction().add(...ixs);
        tx.feePayer = deployer.publicKey;
        tx.recentBlockhash = blockhash;
        tx.sign(deployer, ...signers.filter((s) => !s.publicKey.equals(deployer.publicKey)));
        const raw = tx.serialize();
        if (raw.length > MAX_TX_SIZE) throw new Error(`${label} is ${raw.length} bytes`);
        const sig = await connection.sendRawTransaction(raw, { preflightCommitment: "confirmed" });
        const res = await connection.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, "confirmed");
        if (res.value.err) throw new Error(`${label} failed: ${JSON.stringify(res.value.err)}`);
        return sig;
      } catch (e) {
        const msg = String(e.message || e);
        const retryable = /blockhash|timed out|429|503|ECONNRESET|fetch failed/i.test(msg);
        if (!retryable || attempt >= 4) {
          if (e.logs) console.error(e.logs.join("\n"));
          throw e;
        }
        console.log(`  retrying ${label} (${msg.slice(0, 80)})`);
        await sleep(1500 * attempt);
      }
    }
  }

  async function step(name, fn) {
    if (state.done[name]) {
      console.log(`skip   ${name}`);
      return;
    }
    const result = await fn();
    state.done[name] = result || true;
    saveState(state);
    console.log(`done   ${name}${typeof result === "string" ? `  ${result}` : ""}`);
  }

  const exists = async (k) => (await connection.getAccountInfo(k, "confirmed")) !== null;
  const vaultNonce = async (v) => (await program.account.vault.fetch(v.address)).nonce.toNumber();

  /**
   * Runs one signed vault operation. The payload is fixed in the state file
   * before the first signature is produced, so a resumed run signs exactly
   * the same message for the same nonce.
   */
  async function vaultOp(name, v, makeOp, buildExecute) {
    await step(name, async () => {
      let rec = state.ops[name];
      const current = await vaultNonce(v);
      if (rec && current > rec.nonce) return "already consumed on chain";
      if (!rec) {
        const payload = program.coder.types.encode("opEnvelope", {
          nextCommitment: [...commitment(v.seed, v.address, current + 1)],
          op: makeOp(),
        });
        rec = { nonce: current, payload: payload.toString("hex") };
        state.ops[name] = rec;
        saveState(state);
      }
      const payload = Buffer.from(rec.payload, "hex");
      const signature = sign(v.seed, v.address, rec.nonce, opDigest(programId, v.address, rec.nonce, payload));
      const pending = pendingPda(v.address);

      // Clear a staged operation left by another step or an older nonce.
      if (await exists(pending)) {
        const staged = await program.account.pendingOp.fetch(pending);
        const same =
          staged.nonce.toNumber() === rec.nonce &&
          Buffer.from(staged.payload).subarray(0, staged.payloadLen).equals(payload);
        if (!same) {
          const ix = await program.methods.cancelOp().accountsPartial({ stager: deployer.publicKey, pending }).instruction();
          await send("cancel_op", [ix]);
        }
      }
      if (!(await exists(pending))) {
        const ix = await program.methods
          .stageOp(payload)
          .accountsPartial({ stager: deployer.publicKey, vault: v.address })
          .instruction();
        await send("stage_op", [ix]);
      }
      for (const chunk of [0, 1]) {
        const ix = await program.methods
          .writeSignature(chunk, signature.subarray(chunk * CHUNK, (chunk + 1) * CHUNK))
          .accountsPartial({ stager: deployer.publicKey, pending })
          .instruction();
        await send(`write_signature(${chunk})`, [ix]);
      }
      const ix = await buildExecute(pending);
      return send(name, [ComputeBudgetProgram.setComputeUnitLimit({ units: EXECUTE_CU_LIMIT }), ix]);
    });
  }

  // -------------------------------------------------------------------------
  // Setup: funding, mint, token accounts, config
  // -------------------------------------------------------------------------

  await step("fund actors", async () => {
    const amounts = {
      treasury: 0.01,
      maya: 0.6,
      atlasOps: 0.5,
      guardian: 0.01,
      agentSession: 0.01,
      vendorSearch: 0.003,
      vendorInference: 0.003,
      vendorData: 0.003,
    };
    const ixs = ACTORS.map((n) =>
      SystemProgram.transfer({ fromPubkey: deployer.publicKey, toPubkey: a[n].publicKey, lamports: Math.round(amounts[n] * SOL) })
    );
    return send("fund actors", ixs);
  });

  await step("create mock USDC mint", async () => {
    if (await exists(mint)) return "exists";
    return send(
      "create mint",
      [
        SystemProgram.createAccount({
          fromPubkey: deployer.publicKey,
          newAccountPubkey: mint,
          space: MINT_SIZE,
          lamports: await getMinimumBalanceForRentExemptMint(connection),
          programId: TOKEN_PROGRAM_ID,
        }),
        createInitializeMint2Instruction(mint, 6, deployer.publicKey, null),
      ],
      [mintKp]
    );
  });

  await step("create token accounts and mint USDC", async () => {
    const owners = ["treasury", "maya", "atlasOps", "vendorSearch", "vendorInference", "vendorData"];
    return send("token accounts", [
      ...owners.map((n) =>
        createAssociatedTokenAccountIdempotentInstruction(deployer.publicKey, ata(a[n].publicKey), a[n].publicKey, mint)
      ),
      createMintToInstruction(mint, ata(a.maya.publicKey), deployer.publicKey, 1_000 * USDC),
      createMintToInstruction(mint, ata(a.atlasOps.publicKey), deployer.publicKey, 5_000 * USDC),
    ]);
  });

  await step("init config", async () => {
    if (await exists(configPda)) {
      const c = await program.account.config.fetch(configPda);
      if (!c.usdcMint.equals(mint)) {
        throw new Error(
          `config already exists with USDC mint ${c.usdcMint.toBase58()}; this script seeds a fresh deployment`
        );
      }
      return "exists";
    }
    const ix = await program.methods
      .initConfig(mint, a.treasury.publicKey, BETA.feeBps, BETA.feeCapSol, BETA.feeCapUsdc, BETA.vaultCapSol, BETA.vaultCapUsdc)
      .accountsPartial({ admin: deployer.publicKey })
      .instruction();
    return send("init_config", [ix]);
  });

  const treasury = (await program.account.config.fetch(configPda)).treasury;

  // -------------------------------------------------------------------------
  // Vaults and deposits
  // -------------------------------------------------------------------------

  async function createVault(v, kind, handle, guardian) {
    await step(`create vault ${v.name}`, async () => {
      if (await exists(v.address)) return "exists";
      const ix = await program.methods
        .createVault([...v.id], [...commitment(v.seed, v.address, 0)], kind, handle, guardian)
        .accountsPartial({
          payer: deployer.publicKey,
          config: configPda,
          vault: v.address,
          usdcMint: mint,
          vaultUsdc: v.usdc,
          handleClaim: handle ? handlePda(handle) : null,
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .instruction();
      return send("create_vault", [ix]);
    });
  }

  await createVault(vaults.maya, { personal: {} }, state.handles.maya, null);
  await createVault(vaults.atlas, { organization: {} }, state.handles.atlas, a.guardian.publicKey);

  async function deposit(name, v, who, asset, amount) {
    await step(name, async () => {
      const isUsdc = asset === "usdc";
      const ix = await program.methods
        .deposit(isUsdc ? { usdc: {} } : { sol: {} }, amount)
        .accountsPartial({
          depositor: who.publicKey,
          config: configPda,
          vault: v.address,
          usdcMint: isUsdc ? mint : null,
          depositorUsdc: isUsdc ? ata(who.publicKey) : null,
          vaultUsdc: isUsdc ? v.usdc : null,
          tokenProgram: isUsdc ? TOKEN_PROGRAM_ID : null,
        })
        .instruction();
      return send(name, [ix], [who]);
    });
  }

  await deposit("maya deposits SOL", vaults.maya, a.maya, "sol", sol(0.4));
  await deposit("maya deposits USDC", vaults.maya, a.maya, "usdc", usdc(750));
  await deposit("atlas deposits SOL", vaults.atlas, a.atlasOps, "sol", sol(0.3));
  await deposit("atlas deposits USDC", vaults.atlas, a.atlasOps, "usdc", usdc(4_000));

  // -------------------------------------------------------------------------
  // WOTS withdrawal from the personal vault
  // -------------------------------------------------------------------------

  await vaultOp(
    "maya withdraws 25 USDC",
    vaults.maya,
    () => ({ withdraw: { asset: { usdc: {} }, amount: usdc(25), destination: a.maya.publicKey } }),
    (pending) =>
      program.methods
        .executeWithdraw()
        .accountsPartial({
          config: configPda,
          vault: vaults.maya.address,
          pending,
          stager: deployer.publicKey,
          destination: a.maya.publicKey,
          treasury,
          usdcMint: mint,
          vaultUsdc: vaults.maya.usdc,
          destinationUsdc: ata(a.maya.publicKey),
          treasuryUsdc: ata(treasury),
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .instruction()
  );

  // -------------------------------------------------------------------------
  // Agent spend account on the organisation vault
  // -------------------------------------------------------------------------

  const atlas = vaults.atlas;
  const agent = spendPda(atlas.address, 0);
  const zero = new BN(0);

  if (!state.agentExpiry) {
    state.agentExpiry = Math.floor(Date.now() / 1000) + 30 * 86_400;
    saveState(state);
  }
  const agentPolicy = (dailyUsdc) => ({
    sol: { perTx: sol(0.005), daily: sol(0.02), weekly: sol(0.05) },
    usdc: { perTx: usdc(5), daily: usdc(dailyUsdc), weekly: usdc(250) },
    allowlist: [],
    refillSol: { targetBalance: sol(0.02), maxPerRefill: sol(0.02), maxPerDay: sol(0.05) },
    refillUsdc: { targetBalance: usdc(40), maxPerRefill: usdc(40), maxPerDay: usdc(120) },
    sessionExpiresAt: new BN(state.agentExpiry),
  });

  const spendOpAccounts = (pending) => ({ vault: atlas.address, pending, stager: deployer.publicKey, spend: agent });

  await vaultOp(
    "atlas opens the research agent spend account",
    atlas,
    () => ({
      openSpend: {
        sessionKey: a.agentSession.publicKey,
        label: "research agent",
        handle: state.handles.agent,
        policy: agentPolicy(50),
      },
    }),
    (pending) =>
      program.methods
        .executeOpenSpend()
        .accountsPartial({
          payer: deployer.publicKey,
          config: configPda,
          vault: atlas.address,
          pending,
          stager: deployer.publicKey,
          spend: agent,
          policy: policyPda(agent),
          usdcMint: mint,
          spendUsdc: ata(agent),
          handleClaim: handlePda(state.handles.agent),
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .instruction()
  );

  async function refill(name, asset) {
    await step(name, async () => {
      const isUsdc = asset === "usdc";
      const ix = await program.methods
        .refill(isUsdc ? { usdc: {} } : { sol: {} })
        .accountsPartial({
          config: configPda,
          vault: atlas.address,
          spend: agent,
          policy: policyPda(agent),
          usdcMint: isUsdc ? mint : null,
          vaultUsdc: isUsdc ? atlas.usdc : null,
          spendUsdc: isUsdc ? ata(agent) : null,
          tokenProgram: isUsdc ? TOKEN_PROGRAM_ID : null,
        })
        .instruction();
      return send(name, [ix]);
    });
  }

  await refill("refill agent SOL", "sol");
  await refill("refill agent USDC", "usdc");

  // x402 style payments: the reference is SHA-256 of the payment id.
  const payments = [
    ["vendorSearch", 1.25, "x402:search:q_7f3a91"],
    ["vendorInference", 3.4, "x402:inference:run_20c4d8"],
    ["vendorData", 0.8, "x402:data:feed_9b17e2"],
    ["vendorInference", 2.15, "x402:inference:run_5e66a0"],
    ["vendorSearch", 0.6, "x402:search:q_c41b07"],
  ];
  for (const [vendor, amount, paymentId] of payments) {
    await step(`agent pays ${paymentId}`, async () => {
      const ix = await program.methods
        .spendTransfer({ usdc: {} }, usdc(amount), [...sha256(Buffer.from(paymentId))])
        .accountsPartial({
          sessionKey: a.agentSession.publicKey,
          config: configPda,
          spend: agent,
          policy: policyPda(agent),
          recipient: a[vendor].publicKey,
          treasury,
          usdcMint: mint,
          spendUsdc: ata(agent),
          recipientUsdc: ata(a[vendor].publicKey),
          treasuryUsdc: ata(treasury),
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .instruction();
      return send("spend_transfer", [ix], [a.agentSession]);
    });
  }

  await refill("top up agent USDC", "usdc");

  // -------------------------------------------------------------------------
  // Freeze, unfreeze, policy update
  // -------------------------------------------------------------------------

  await step("guardian freezes the agent", async () => {
    const spend = await program.account.spendAccount.fetch(agent);
    if (spend.frozen) return "already frozen";
    const ix = await program.methods
      .freezeSpend()
      .accountsPartial({ authority: a.guardian.publicKey, vault: atlas.address, spend: agent })
      .instruction();
    return send("freeze_spend", [ix], [a.guardian]);
  });

  await vaultOp(
    "atlas unfreezes the agent",
    atlas,
    () => ({ unfreezeSpend: { spendIndex: 0 } }),
    (pending) => program.methods.executeUnfreezeSpend().accountsPartial(spendOpAccounts(pending)).instruction()
  );

  await vaultOp(
    "atlas raises the agent daily USDC limit",
    atlas,
    () => ({ updatePolicy: { spendIndex: 0, policy: agentPolicy(75) } }),
    (pending) =>
      program.methods
        .executeUpdatePolicy()
        .accountsPartial({ ...spendOpAccounts(pending), policy: policyPda(agent) })
        .instruction()
  );

  // -------------------------------------------------------------------------
  // Summary
  // -------------------------------------------------------------------------

  console.log("\nSeeded accounts");
  console.log(`  mock USDC mint     ${mint.toBase58()}`);
  console.log(`  treasury           ${treasury.toBase58()}`);
  console.log(`  vault ${state.handles.maya.padEnd(12)} ${vaults.maya.address.toBase58()}`);
  console.log(`  vault ${state.handles.atlas.padEnd(12)} ${atlas.address.toBase58()}`);
  console.log(`  agent ${state.handles.agent.padEnd(12)} ${agent.toBase58()}`);
  for (const v of Object.values(vaults)) {
    const acc = await program.account.vault.fetch(v.address);
    console.log(`  ${v.name} vault nonce ${acc.nonce.toNumber()}, open spend accounts ${acc.openSpends}`);
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
