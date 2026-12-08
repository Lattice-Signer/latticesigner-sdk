# Starter Wave backlog

Test command unless stated otherwise:
`npm ci && npm run typecheck && npm run lint && npm test && npm run build`

## 1. Browser example with encrypted seed storage (High, 200)

- **Context:** wallet teams need a reference for keeping the seed at rest.
- **Affected files:** examples/browser/ (new)
- **Scope:** `examples/browser/`: wrap the seed with a non-extractable WebCrypto
  AES-GCM key stored in IndexedDB; sign an entry.
- **Hints:** passphrase-derived keys need PBKDF2 parameters documented. Do not
  put this in the core package.
- **Done:** runs from a static server; round trip covered by a test.

## 2. OpenZeppelin smart account authorization helper (High, 200)

- **Context:** `mldsa-verifier` works with `stellar-accounts`, but the SDK cannot
  build its `AuthPayload`.
- **Affected files:** src/oz.ts (new), src/index.ts, test/
- **Scope:** new `src/oz.ts`: digest of `{account, signature_payload,
  context_rule_ids}` and the `AuthPayload` `ScVal`.
- **Hints:** mirror `contracts/mldsa-verifier/tests/oz_account.rs`; add shared
  vectors generated in the contract repo.
- **Done:** byte-exact vector tests.

## 3. KMS adapter for `PqSigner` (Medium, 150)

- **Context:** custodians keep keys in a KMS.
- **Affected files:** examples/kms/ (new), src/sign.ts (PqSigner interface)
- **Scope:** `examples/kms/` for one provider that offers ML-DSA signing.
- **Hints:** confirm the provider supports pure ML-DSA with a context string; if
  it does not, document that it cannot be used.
- **Done:** adapter plus a test with a mocked client.

## 4. Rotation helper (Medium, 150)

- **Context:** rotation takes two transactions in a specific order.
- **Affected files:** src/account.ts, test/account.test.ts
- **Scope:** `rotateSigner()` that adds, confirms, then removes.
- **Hints:** never remove before the new signer is confirmed on chain; read the
  new id from the return value.
- **Done:** tests with a fake `RpcClient`, including a failed add.

## 5. Surface restore preambles (Medium, 150)

- **Context:** `prepareWithPqAuth` throws when entries are archived.
- **Affected files:** src/account.ts, test/account.test.ts
- **Scope:** return a restore transaction the caller can submit first.
- **Hints:** `rpc.Api.isSimulationRestore`.
- **Done:** test covering the restore path.

## 6. Typed contract errors (Trivial, 100)

- **Context:** simulation failures show `Error(Contract, #N)`.
- **Affected files:** src/account.ts, test/account.test.ts
- **Scope:** map codes 1 to 7 to names and include them in thrown errors.
- **Hints:** codes are listed in the contract README; do not guess for errors
  raised by other contracts in the call tree.
- **Done:** unit tests per code.
