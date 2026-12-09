import {
  Address,
  nativeToScVal,
  Operation,
  rpc,
  scValToNative,
  TimeoutInfinite,
  TransactionBuilder,
  xdr,
  Account,
  type Transaction,
} from "@stellar/stellar-sdk";
import { signAccountEntries, type AccountSigner } from "./auth.js";
import { encodeKind } from "./encode.js";
import { LEVELS, type MlDsaLevel } from "./keys.js";

function publicKeyScVal(level: MlDsaLevel, publicKey: Uint8Array): xdr.ScVal {
  if (publicKey.length !== LEVELS[level].publicKeyLength) {
    throw new RangeError(`${level} public key must be ${LEVELS[level].publicKeyLength} bytes`);
  }
  return xdr.ScVal.scvBytes(publicKey);
}

/**
 * Operation that deploys a `pq-account` from an uploaded Wasm hash, with its
 * first signer (id 0).
 */
export function deployAccountOperation(params: {
  deployer: string;
  wasmHash: Uint8Array;
  level: MlDsaLevel;
  publicKey: Uint8Array;
  salt?: Uint8Array;
}) {
  return Operation.createCustomContract({
    address: new Address(params.deployer),
    wasmHash: params.wasmHash,
    salt: params.salt ?? globalThis.crypto.getRandomValues(new Uint8Array(32)),
    constructorArgs: [encodeKind(params.level), publicKeyScVal(params.level, params.publicKey)],
  });
}

/** Operation calling `add_signer`. Must be authorized by the account. */
export function addSignerOperation(account: string, level: MlDsaLevel, publicKey: Uint8Array) {
  return Operation.invokeContractFunction({
    contract: account,
    function: "add_signer",
    args: [encodeKind(level), publicKeyScVal(level, publicKey)],
  });
}

/** Operation calling `remove_signer`. Must be authorized by the account. */
export function removeSignerOperation(account: string, signerId: number) {
  return Operation.invokeContractFunction({
    contract: account,
    function: "remove_signer",
    args: [xdr.ScVal.scvU32(signerId)],
  });
}

/** Operation calling SEP-41 `transfer` on a token contract (including a SAC). */
export function transferOperation(token: string, from: string, to: string, amount: bigint) {
  return Operation.invokeContractFunction({
    contract: token,
    function: "transfer",
    args: [
      new Address(from).toScVal(),
      new Address(to).toScVal(),
      nativeToScVal(amount, { type: "i128" }),
    ],
  });
}

/** Resources and fee that simulation computed for a prepared transaction. */
export interface ResourceEstimate {
  instructions: number;
  diskReadBytes: number;
  writeBytes: number;
  readOnlyEntries: number;
  readWriteEntries: number;
  /** Resource fee in stroops. */
  resourceFee: bigint;
  /** Size of the unsigned transaction envelope in bytes. */
  transactionBytes: number;
}

/** Reads the resource estimate from a prepared Soroban transaction. */
export function resourceEstimate(transaction: Transaction): ResourceEstimate {
  const envelope = transaction.toEnvelope();
  if (envelope.type !== "envelopeTypeTx" || envelope.v1.tx.ext.type !== "sorobanData") {
    throw new Error("transaction has no Soroban data; simulate it first");
  }
  const data = envelope.v1.tx.ext.sorobanData;
  return {
    instructions: data.resources.instructions,
    diskReadBytes: data.resources.diskReadBytes,
    writeBytes: data.resources.writeBytes,
    readOnlyEntries: data.resources.footprint.readOnly.length,
    readWriteEntries: data.resources.footprint.readWrite.length,
    resourceFee: BigInt(data.resourceFee.toString()),
    transactionBytes: envelope.toXdr().length,
  };
}

/** The part of `rpc.Server` that {@link prepareWithPqAuth} needs. */
export type RpcClient = Pick<rpc.Server, "simulateTransaction" | "getLatestLedger">;

export interface PrepareParams {
  server: RpcClient;
  /** Fee payer. Its Ed25519 signature on the envelope is added by the caller. */
  source: Account;
  /** A single `invokeHostFunction` operation. */
  operation: xdr.Operation;
  /** The `pq-account` that must authorize the operation. */
  account: string;
  signers: AccountSigner[];
  networkPassphrase: string;
  /** Inclusion fee in stroops. */
  fee?: string;
  /** How many ledgers the authorization and the transaction stay valid (default 60). */
  validForLedgers?: number;
  /**
   * Bound the transaction by the local clock instead of by ledger number. By
   * default the transaction carries ledger bounds only, so a computer whose
   * clock is behind the network cannot make it expire before submission.
   */
  timeoutSeconds?: number;
}

export interface PreparedTransaction {
  /** Ready for the fee payer to sign and submit. */
  transaction: Transaction;
  authEntries: xdr.SorobanAuthorizationEntry[];
  estimate: ResourceEstimate;
  /** Decoded return value of the simulated call. */
  returnValue: unknown;
}

function expectSuccess(
  simulation: rpc.Api.SimulateTransactionResponse,
  stage: string,
): rpc.Api.SimulateTransactionSuccessResponse {
  if (rpc.Api.isSimulationError(simulation)) {
    throw new Error(`${stage} simulation failed: ${simulation.error}`);
  }
  if (rpc.Api.isSimulationRestore(simulation)) {
    throw new Error(`${stage} simulation needs archived entries to be restored first`);
  }
  return simulation;
}

/**
 * Builds a transaction authorized by a `pq-account`:
 *
 * 1. simulate to record which authorization entries are required;
 * 2. sign the account's entries with ML-DSA;
 * 3. simulate again with the signed entries, so that the footprint and resources
 *    include `__check_auth` and signature verification;
 * 4. assemble the final transaction.
 */
export async function prepareWithPqAuth(params: PrepareParams): Promise<PreparedTransaction> {
  const { server, source, operation, account, signers, networkPassphrase } = params;
  const sequence = source.sequenceNumber();
  const { sequence: latest } = await server.getLatestLedger();
  const validUntilLedger = latest + (params.validForLedgers ?? 60);
  const build = (op: xdr.Operation, forSource: Account) => {
    const builder = new TransactionBuilder(forSource, {
      fee: params.fee ?? "10000",
      networkPassphrase,
    }).addOperation(op);
    if (params.timeoutSeconds !== undefined) {
      builder.setTimeout(params.timeoutSeconds);
    } else {
      builder.setTimeout(TimeoutInfinite).setLedgerbounds(0, validUntilLedger);
    }
    return builder.build();
  };
  // `build` advances the account's sequence number, so each draft gets a copy.
  const draftSource = () => new Account(source.accountId(), sequence);

  const recorded = expectSuccess(
    await server.simulateTransaction(build(operation, draftSource())),
    "recording",
  );
  const authEntries = await signAccountEntries(recorded.result?.auth ?? [], account, signers, {
    networkPassphrase,
    validUntilLedger,
  });

  const body = operation.body;
  if (body.type !== "invokeHostFunction") {
    throw new TypeError("operation must be invokeHostFunction");
  }
  const signedOperation = Operation.invokeHostFunction({
    func: body.invokeHostFunctionOp.hostFunction,
    auth: authEntries,
  });
  const draft = build(signedOperation, source);
  const enforced = expectSuccess(await server.simulateTransaction(draft), "enforcing");
  const transaction = rpc.assembleTransaction(draft, enforced).build();

  return {
    transaction,
    authEntries,
    estimate: resourceEstimate(transaction),
    returnValue: enforced.result ? scValToNative(enforced.result.retval) : undefined,
  };
}
