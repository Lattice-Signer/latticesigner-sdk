import { Account, Keypair, rpc, SorobanDataBuilder, xdr } from "@stellar/stellar-sdk";
import { describe, expect, it } from "vitest";
import {
  addSignerOperation,
  createSigner,
  deployAccountOperation,
  generateKeypair,
  prepareWithPqAuth,
  removeSignerOperation,
  transferOperation,
  type RpcClient,
} from "../src/index.js";
import { contractId, vectorEntry } from "./helpers.js";

const account = contractId(1);
const keypair = generateKeypair("ml-dsa-65");
const signers = [{ signerId: 0, signer: createSigner(keypair) }];
const source = () => new Account(Keypair.random().publicKey(), "100");

/** Stands in for Stellar RPC: records each simulated transaction. */
function fakeServer(seen: string[][]): RpcClient {
  return {
    getLatestLedger: async () => ({ id: "x", sequence: 500, protocolVersion: "30" }) as never,
    simulateTransaction: async (tx) => {
      const envelope = (tx as { toEnvelope(): xdr.TransactionEnvelope }).toEnvelope();
      if (envelope.type !== "envelopeTypeTx") throw new Error("envelope");
      const body = envelope.v1.tx.operations[0]!.body;
      if (body.type !== "invokeHostFunction") throw new Error("operation");
      seen.push(
        body.invokeHostFunctionOp.auth.map((entry) =>
          entry.credentials.type === "sorobanCredentialsAddress"
            ? entry.credentials.address.signature.type
            : entry.credentials.type,
        ),
      );
      return {
        _parsed: true,
        id: "1",
        latestLedger: 500,
        events: [],
        minResourceFee: "1234",
        // Real RPC repeats the minimum resource fee inside `transactionData`.
        transactionData: new SorobanDataBuilder()
          .setResources(5_000_000, 10, 20)
          .setResourceFee(1234n),
        result: { auth: [vectorEntry(account)], retval: xdr.ScVal.scvU32(1) },
      } as unknown as rpc.Api.SimulateTransactionResponse;
    },
  };
}

describe("operations", () => {
  it("builds invoke and deploy operations", () => {
    for (const operation of [
      addSignerOperation(account, "ml-dsa-65", keypair.publicKey),
      removeSignerOperation(account, 0),
      transferOperation(contractId(2), account, contractId(3), 5n),
      deployAccountOperation({
        deployer: Keypair.random().publicKey(),
        wasmHash: new Uint8Array(32),
        level: "ml-dsa-65",
        publicKey: keypair.publicKey,
      }),
    ]) {
      expect(operation.body.type).toBe("invokeHostFunction");
    }
  });

  it("rejects a public key of the wrong length", () => {
    expect(() => addSignerOperation(account, "ml-dsa-44", keypair.publicKey)).toThrow(/1312/);
  });
});

describe("prepareWithPqAuth", () => {
  it("records, signs, re-simulates and assembles", async () => {
    const seen: string[][] = [];
    const prepared = await prepareWithPqAuth({
      server: fakeServer(seen),
      source: source(),
      operation: transferOperation(contractId(2), account, contractId(3), 250n),
      account,
      signers,
      networkPassphrase: "Test SDF Network ; September 2015",
    });
    // First simulation carries no auth, the second the signed vector.
    expect(seen).toEqual([[], ["scvVec"]]);
    expect(prepared.transaction.sequence).toBe("101");
    expect(prepared.estimate.instructions).toBe(5_000_000);
    expect(prepared.estimate.resourceFee).toBe(1234n);
    expect(prepared.returnValue).toBe(1);
    // Ledger bounds, not the local clock, limit the transaction's life.
    expect(prepared.transaction.timeBounds?.maxTime).toBe("0");
    expect(prepared.transaction.ledgerBounds).toEqual({ minLedger: 0, maxLedger: 560 });
  });

  it("uses the local clock only when asked", async () => {
    const prepared = await prepareWithPqAuth({
      server: fakeServer([]),
      source: source(),
      operation: transferOperation(contractId(2), account, contractId(3), 250n),
      account,
      signers,
      networkPassphrase: "Test SDF Network ; September 2015",
      timeoutSeconds: 30,
    });
    expect(Number(prepared.transaction.timeBounds?.maxTime)).toBeGreaterThan(0);
    expect(prepared.transaction.ledgerBounds).toBeUndefined();
  });

  it("reports a failed simulation", async () => {
    const server = {
      ...fakeServer([]),
      simulateTransaction: async () =>
        ({ _parsed: true, error: "boom", events: [], id: "1", latestLedger: 1 }) as never,
    };
    await expect(
      prepareWithPqAuth({
        server,
        source: source(),
        operation: removeSignerOperation(account, 0),
        account,
        signers,
        networkPassphrase: "Test SDF Network ; September 2015",
      }),
    ).rejects.toThrow(/recording simulation failed: boom/);
  });
});
