# QuantSafe Program

The onchain program behind [QuantSafe](https://usequantsafe.com), the quantum resistant onchain bank for people and AI agents. QuantSafe is in public beta on Solana, with balance caps and a capped fee.

Full documentation, including every account field, event and error code: [docs.usequantsafe.com/protocol/program-reference](https://docs.usequantsafe.com/protocol/program-reference).

| | |
|---|---|
| Program name | `quantsafe` |
| Program ID | `2oXbCoD5JXXEV4wMmyPZ67Nd7632TseDfVfKGevKSzmL` |
| Framework | Anchor 0.31.1 crates, anchor-cli 0.31.0, SBPF v3 build (platform-tools v1.58), deployed with Agave 4.5 |
| Assets | SOL and USDC (SPL Token or Token-2022 mint, through the Anchor token interface) |
| Vault signatures | Winternitz one time signatures, scheme id 1, `WOTS-SHA256-N24-W16` |

## What it does

Every QuantSafe account has two parts.

**The vault** holds the long term balance in a program address. Nothing signed with Ed25519 can move it or change it. Every vault action needs a Winternitz one time signature (WOTS), which relies only on SHA-256. Someone who can derive Ed25519 private keys from public keys, for example with a large quantum computer, still cannot touch a vault.

**Spend accounts** hold day to day balances. Each one belongs to one vault, is controlled by an Ed25519 session key, and is bounded by an onchain policy: per transaction, daily and weekly limits for each asset, an optional recipient allowlist, and a session expiry. People use spend accounts for payments; AI agents use them to pay for APIs, data and compute, for example over x402. A permissionless refill tops a spend account up from its vault within limits the vault owner signed. If a session key leaks, the loss is bounded by the spend balance and the policy.

Two more roles exist, both with narrow powers:

- **Guardian** (optional, per vault): an Ed25519 key that can freeze the vault's spend accounts. It cannot move funds and cannot unfreeze.
- **Relayer**: anyone. Every vault instruction can be submitted and paid for by any account, because authority comes only from the WOTS signature.

The admin can change fees, caps, the treasury and the pause flags. The admin has no instruction that touches a vault, a spend account's funds or a policy.

## Winternitz scheme 1

Constants live in `programs/quantsafe/src/wots.rs`.

| Parameter | Value |
|---|---|
| Chain value size `N` | 24 bytes (SHA-256 truncated) |
| Winternitz parameter `W` | 16 (4 bit digits), 15 steps per chain |
| Message digits | 64 (the 32 byte digest, high nibble first) |
| Checksum digits | 3, big endian, `C = sum(15 - m_i)` |
| Chains | 67 |
| Signature size | 67 x 24 = 1608 bytes |

```
F(vault, nonce, chain, step, x) = SHA256("QSW1" || vault || nonce_le || chain || step || x)[0..24]
sk_i       = SHA256("QSSK" || seed || nonce_le || i)[0..24]          (client side)
pk_i       = F applied 15 times to sk_i, steps 0..14
commitment = SHA256("QSPK" || pk_0 || ... || pk_66)
digest     = SHA256("QSOP" || program_id || vault || nonce_le || SHA256(payload))
sig_i      = F applied m_i times to sk_i
```

The program verifies by walking each `sig_i` from position `m_i` to the end of its chain and comparing the compressed result with `vault.commitment`. Every chain step is bound to the vault, the nonce, the chain index and the step index, so a chain value from one vault or nonce is useless anywhere else. Verification is at most 1005 chain hashes; because of the checksum no real digest needs more than 990. On chain, hashing uses the `sol_sha256` syscall.

Each key signs exactly one message. Every operation names the commitment of the key for the next nonce, so executing an operation always rotates the vault key. `tests/helpers/wots.ts` is a byte exact TypeScript client, checked against a fixed test vector shared with the Rust unit tests.

## Vault operations

A signature does not fit in one transaction together with the operation, so vault operations run in two phases:

1. `stage_op(payload)` creates a `PendingOp` buffer for (vault, stager) and records the vault's current nonce. The payload is the Borsh encoding of an `OpEnvelope { next_commitment, op }`, 1 to 640 bytes. It is decoded and validated here, before any signature is published, so a malformed or invalid operation is rejected while the one time key is unused.
2. `write_signature(chunk, data)` uploads the signature in two 804 byte chunks. A small payload and chunk 0 fit in the same transaction as `stage_op`. A chunk can be rewritten until execution.
3. `execute_<op>()` can be sent by anyone. It checks that both chunks are present, that the staged nonce is still the vault nonce, the scheme id, the signature, and that the operation kind matches the instruction. It then applies the operation, rotates `vault.commitment` to `next_commitment`, increments the nonce, closes the buffer back to the stager, and emits `VaultOpExecuted` plus the operation's own event.

`cancel_op()` closes a staged buffer and returns its rent to the stager.

The operations are `Withdraw`, `OpenSpend`, `UpdatePolicy`, `RotateSessionKey`, `UnfreezeSpend`, `CloseSpend`, `SetHandle` and `SetGuardian`, each with its own execute instruction. None of them is blocked by either pause flag.

### Consumed without being applied

Once a signature is on chain, the operation it signs must never be replaced by a different message at the same nonce, because that would sign twice with one Winternitz key. Three conditions can change between staging and execution through no fault of the signer. When the signature, nonce, scheme and kind checks pass and one of them is hit, the execute instruction succeeds without applying the operation: the vault still rotates to `next_commitment`, the nonce still increments, the buffer still closes to the stager, and the program emits `VaultOpSkipped { vault, nonce, kind, reason, next_commitment, timestamp }` instead of `VaultOpExecuted`.

| Reason | When |
|---|---|
| `HandleTaken` | The handle in a `SetHandle` or `OpenSpend` was claimed by someone else. For `OpenSpend` nothing is opened: the accounts the instruction created are closed again and their rent goes back to the payer. |
| `InsufficientFunds` | The vault balance no longer covers a `Withdraw` and its fee. |
| `NotFrozen` | The spend account in an `UnfreezeSpend` is not frozen. |

The signer then signs the next operation with the next key. Every other failure (bad signature, incomplete signature, stale nonce, wrong or missing accounts, malformed payload) is an error and changes nothing; wrong accounts are fixed by resubmitting the same staged operation with the right accounts.

Clients should still check handle availability and balances before signing, and send the stage, both chunks and the execute back to back.

## Accounts and seeds

| Account | Seeds | Contents |
|---|---|---|
| `Config` | `["config"]` | admin, pending admin, USDC mint, treasury, fee rate and caps, vault caps, pause flags |
| `Vault` | `["vault", vault_id]` | client chosen 32 byte id, commitment, scheme id, nonce, kind, handle, guardian, spend counters, timestamps |
| `SpendAccount` | `["spend", vault, index as u32 LE]` | vault, index, session key and expiry, label, handle, frozen flag |
| `Policy` | `["policy", spend]` | limits per asset, allowlist, refill rules, window starts and counters |
| `HandleClaim` | `["handle", handle]` | handle, target (vault or spend account), owning vault |
| `PendingOp` | `["op", vault, stager]` | staged payload and signature (zero copy, 2344 bytes) |

SOL is held as lamports above the rent exempt minimum of the vault or spend account. USDC is held in the associated token account of the vault or spend account; the vault's is created by `create_vault` and the spend account's by `execute_open_spend`. Clients derive `vault_id` from the owner's seed so a restored wallet can find its vault.

Handles are 3 to 32 characters from `a-z`, `0-9`, `-` and `_`, start and end with a letter or digit, and are stored without the `.quantsafe` suffix. A handle resolves with one account read.

## Instructions

| Group | Instruction | Signer |
|---|---|---|
| Admin | `init_config`, `update_config`, `set_pause`, `propose_admin`, `cancel_admin_proposal` | admin (payer for `init_config`) |
| Admin | `accept_admin` | proposed admin |
| Vaults | `create_vault(vault_id, commitment, kind, handle, guardian)` | any payer |
| Vaults | `deposit(asset, amount)` | depositor |
| Vault operations | `stage_op`, `write_signature`, `cancel_op` | stager (any account) |
| Vault operations | `execute_withdraw`, `execute_open_spend`, `execute_update_policy`, `execute_rotate_session_key`, `execute_unfreeze_spend`, `execute_close_spend`, `execute_set_handle`, `execute_set_guardian` | none required (a payer signs where accounts are created) |
| Spend accounts | `spend_transfer(asset, amount, reference)` | session key |
| Spend accounts | `refill(asset)` | none (permissionless crank) |
| Spend accounts | `freeze_spend()` | guardian or session key |

USDC accounts on `deposit`, `execute_withdraw`, `spend_transfer` and `refill` are optional accounts: pass them for USDC and pass `null` for SOL. Optional handle claim accounts are passed when the operation names a handle and omitted otherwise.

`spend_transfer` checks, in order: spend pause, frozen, session expiry, asset enabled, nonzero amount, per transaction limit, daily limit, weekly limit, allowlist, balance. For USDC the allowlisted recipient is the owner of the destination token account. `reference` carries an x402 payment id or any 32 byte reference, and is emitted in `SpendTransfer`.

`refill` moves `min(target - balance, max_per_refill, max_per_day - refilled_today, vault balance)`, where zero caps are ignored.

Spend and refill limits use fixed windows: a day is 86,400 seconds and a week 604,800 seconds, both starting when the policy is created. `UpdatePolicy` keeps the current window counters.

### Policy rules

`InvalidPolicy` is returned unless all of these hold:

1. The allowlist has at most 8 entries, no duplicates and no default key.
2. A disabled asset (`per_tx == 0`) has zero daily and weekly limits and an all zero refill rule.
3. For an enabled asset, `per_tx <= daily` and `per_tx <= weekly` when those are set, and `daily <= weekly` when both are set.
4. Refills off (`target_balance == 0`) means `max_per_refill` and `max_per_day` are zero.
5. Refills on: `max_per_refill <= target_balance`, and `max_per_refill <= max_per_day` when both are set.
6. `session_expires_at >= 0`, and the label is 1 to 32 bytes.

A vault can have at most 16 open spend accounts. Spend indexes are never reused.

## Pause semantics

| Flag | Blocks | Never blocks |
|---|---|---|
| `deposits_paused` | `deposit` | everything else |
| `spend_paused` | `spend_transfer`, `refill` | vault operations (withdrawals, closing spend accounts, unfreezing), `freeze_spend`, deposits |

Neither flag can stop an owner from withdrawing from a vault or closing a spend account, which sweeps its SOL and USDC back to the vault. `execute_close_spend` also works while the spend account is frozen.

## Fees and caps

```
fee = min(amount * fee_bps / 10_000, cap_for_asset)      (u128 math, cap 0 = no cap)
```

The fee is charged on top of the amount, on `spend_transfer` and on vault withdrawals only. SOL fees go to the treasury wallet and USDC fees to a USDC token account owned by the treasury. A zero fee moves nothing. Deposits, refills, closes and every other instruction are free. `fee_bps` can never exceed 100.

A deposit fails with `VaultCapExceeded` when it would take the vault's balance of that asset above the configured cap. Caps of 0 mean no cap. Direct transfers to a vault address are not checked by the program.

Beta values:

| Setting | Value |
|---|---|
| `fee_bps` | 10 (0.10%) |
| `fee_cap_usdc` | 1,000,000 (1 USDC) |
| `fee_cap_sol` | 10,000,000 lamports (0.01 SOL) |
| `vault_cap_usdc` | 10,000,000,000 (10,000 USDC) |
| `vault_cap_sol` | 50,000,000,000 lamports (50 SOL) |

## Compute and transaction size

Measured on a local validator by the end to end suite: execute instructions use about 85,000 to 185,000 compute units (signature verification is most of it), so a 400,000 unit budget is ample. Every transaction the suite builds fits in 1232 bytes; the largest is `stage_op` plus the first signature chunk at 1181 bytes.

## Repository map

```
programs/quantsafe/src/
  lib.rs        entrypoint, instruction handlers, account contexts
  schema.rs     accounts, enums, seeds, limits, handle validation
  wots.rs       Winternitz verification and the shared test vector
  ops.rs        OpEnvelope, VaultOp, OpKind, SkipReason
  policy.rs     policy validation, windows, refill math
  fees.rs       fee quote
  events.rs     events
  errors.rs     error codes (6000 onwards, append only)
tests/
  helpers/wots.ts      TypeScript client for scheme 1 and payload encoding
  wots.test.ts         test vector and encoding checks
  quantsafe.test.ts    end to end suite on a local validator
scripts/seed/
  seed.js              fills a fresh test deployment with sample activity
Anchor.toml, Cargo.toml, package.json, tsconfig.json
```

## Build and test

```bash
npm install
anchor build                                    # program, IDL and TS types in target/
cargo test -p quantsafe                         # Rust unit tests
anchor test --provider.cluster localnet         # build, start a validator, run the TS suites
```

`Anchor.toml` points at a public Solana cluster by default, so pass `--provider.cluster localnet` for tests. Add `--skip-build` to reuse an existing build. The test validator can take a while to start. The test script sets `NODE_OPTIONS=--no-experimental-strip-types` so recent Node versions hand TypeScript to ts-node.

The end to end suite covers config and admin handoff, vault creation with handles, deposits, caps and the deposit pause, the full WOTS flow with compute logging, signature reuse, tampered and incomplete signatures, stale and cancelled operations, operations consumed without being applied, spend accounts with every limit, allowlists, expiry, disabled assets, freezing and unfreezing, refill rules, the spend pause, session key rotation, policy updates, closing spend accounts, handles, guardians, fees and fee caps, and the size of every transaction.

## Deploy and initialise

Solana only accepts new programs built for SBPF v3, so the deployable binary needs platform-tools v1.58 or later and a Solana CLI from Agave 4.x:

```bash
anchor build                                    # IDL and TS types
(cd programs/quantsafe && cargo build-sbf --tools-version v1.58 --arch v3 --sbf-out-dir ../../target/deploy)
solana program deploy target/deploy/quantsafe.so \
  --program-id target/deploy/quantsafe-keypair.json \
  -k deploy-wallet.json -u <rpc-url>            # Agave 4.x CLI
```

The program keypair is `target/deploy/quantsafe-keypair.json`. Its public key must equal `declare_id!` in `programs/quantsafe/src/lib.rs` and the IDs in `Anchor.toml`.

Then call `init_config` once. The signer becomes the admin.

```ts
await program.methods
  .initConfig(
    usdcMint,
    treasury,
    10,                              // fee_bps
    new BN(10_000_000),              // fee_cap_sol
    new BN(1_000_000),               // fee_cap_usdc
    new BN(50_000_000_000),          // vault_cap_sol
    new BN(10_000_000_000)           // vault_cap_usdc
  )
  .accountsPartial({ admin: admin.publicKey })
  .rpc();
```

The USDC mint is fixed from then on. The treasury needs a USDC token account before the first USDC fee is charged. Use `propose_admin` and `accept_admin` to move the admin role to a multisig. `cancel_admin_proposal` withdraws a proposal that has not been accepted yet.

## Seeding a test deployment

`scripts/seed/seed.js` fills a fresh test deployment with realistic activity: a mock USDC mint with 6 decimals, the config with beta values, a personal and an organisation vault with handles, SOL and USDC deposits, a WOTS signed USDC withdrawal, an agent spend account with a policy and refills, x402 style spend transfers with payment references, a guardian freeze and a signed unfreeze, and a signed policy update.

```bash
anchor build
npm run seed                                    # RPC_URL=<endpoint> to choose the cluster
```

The deployer keypair is read from `deploy-wallet.json` in this folder (or the path in `DEPLOY_WALLET`); it pays for everything, becomes the admin and relays the vault operations. Progress is kept in `scripts/seed/.seed-state-v2.json`, with the generated keypairs, the vault seeds and each finished step, so a failed run resumes where it stopped. Each vault operation stores its payload before it is signed, so a resumed run signs the same message again. Both files hold secret keys, are listed in `.gitignore`, and must never be committed.
