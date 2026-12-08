import { describe, expect, it } from "vitest";
import {
  createSigner,
  encodeSignatures,
  generateKeypair,
  keypairFromSeed,
  signAccountEntries,
  signAuthEntry,
  signPayload,
  verifierKeyId,
  verifyPayload,
} from "../src/index.js";
import { contractId, vectorEntry } from "./helpers.js";

const payload = new Uint8Array(32).fill(5);
const options = { networkPassphrase: "Test SDF Network ; September 2015", validUntilLedger: 10 };

describe("keys and signing", () => {
  it("generates distinct ML-DSA-65 keys by default", () => {
    const a = generateKeypair();
    const b = generateKeypair();
    expect(a.level).toBe("ml-dsa-65");
    expect(a.publicKey).not.toEqual(b.publicKey);
  });

  it("verifies its own hedged signatures and rejects tampering", () => {
    const keypair = generateKeypair("ml-dsa-44");
    const signature = signPayload(payload, keypair);
    expect(verifyPayload(signature, payload, keypair.level, keypair.publicKey)).toBe(true);
    const other = new Uint8Array(32).fill(6);
    expect(verifyPayload(signature, other, keypair.level, keypair.publicKey)).toBe(false);
    expect(verifyPayload(signature.slice(1), payload, keypair.level, keypair.publicKey)).toBe(false);
  });

  it("only signs 32-byte payloads", () => {
    const keypair = generateKeypair("ml-dsa-44");
    expect(() => signPayload(new Uint8Array(31), keypair)).toThrow(/32-byte/);
  });

  it("rejects a seed of the wrong length", () => {
    expect(() => keypairFromSeed("ml-dsa-44", new Uint8Array(16))).toThrow(/32 bytes/);
  });

  it("checks the key length when computing a verifier key id", () => {
    expect(verifierKeyId("ml-dsa-44", new Uint8Array(1312))).toHaveLength(32);
    expect(() => verifierKeyId("ml-dsa-65", new Uint8Array(1312))).toThrow(/1952/);
  });
});

describe("encoding and entries", () => {
  const signature = new Uint8Array(2420);

  it("rejects empty, duplicate and malformed signature lists", () => {
    const one = { signerId: 0, level: "ml-dsa-44" as const, signature };
    expect(() => encodeSignatures([])).toThrow(/at least one/);
    expect(() => encodeSignatures([one, one])).toThrow(/twice/);
    expect(() => encodeSignatures([{ ...one, signerId: -1 }])).toThrow(/invalid signer id/);
    expect(() => encodeSignatures([{ ...one, level: "ml-dsa-65" }])).toThrow(/3309/);
  });

  it("refuses a signer whose signature does not match its public key", async () => {
    const real = generateKeypair("ml-dsa-44");
    const wrong = createSigner(generateKeypair("ml-dsa-44"));
    const lying = { level: real.level, publicKey: real.publicKey, sign: wrong.sign };
    await expect(
      signAuthEntry(vectorEntry(contractId(1)), [{ signerId: 0, signer: lying }], options),
    ).rejects.toThrow(/does not verify/);
  });

  it("fails when no entry belongs to the account", async () => {
    const signer = createSigner(generateKeypair("ml-dsa-44"));
    await expect(
      signAccountEntries(
        [vectorEntry(contractId(1))],
        contractId(9),
        [{ signerId: 0, signer }],
        options,
      ),
    ).rejects.toThrow(/no authorization entry/);
  });
});
