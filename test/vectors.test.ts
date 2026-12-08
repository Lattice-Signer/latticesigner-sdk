import { describe, expect, it } from "vitest";
import {
  authPayload,
  CONTEXT,
  encodeSignatures,
  keypairFromSeed,
  LEVELS,
  signAuthEntry,
  signPayload,
  verifyPayload,
} from "../src/index.js";
import { contractId, fromHex, toHex, vectorEntry, vectors } from "./helpers.js";

const options = {
  networkPassphrase: vectors.auth.networkPassphrase,
  validUntilLedger: vectors.auth.signatureExpirationLedger,
};
const payload = fromHex(vectors.auth.payload);

describe("shared vectors from latticesigner-contract", () => {
  it("uses the same signing context", () => {
    expect(CONTEXT).toBe(vectors.context);
  });

  it("derives the same authorization payload as the Soroban host", () => {
    expect(toHex(authPayload(vectorEntry(contractId(1)), options))).toBe(vectors.auth.payload);
  });

  for (const vector of vectors.vectors) {
    describe(vector.name, () => {
      const keypair = keypairFromSeed(vector.name, fromHex(vector.seed));

      it("derives the same public key", () => {
        expect(LEVELS[vector.name].kind).toBe(vector.kind);
        expect(toHex(keypair.publicKey)).toBe(vector.publicKey);
      });

      it("produces the same deterministic signature", () => {
        const signature = signPayload(payload, keypair, { deterministic: true });
        expect(toHex(signature)).toBe(vector.signature);
      });

      it("verifies the Rust signature", () => {
        expect(
          verifyPayload(fromHex(vector.signature), payload, vector.name, keypair.publicKey),
        ).toBe(true);
      });

      it("encodes the signature list exactly like the contract type", () => {
        const value = encodeSignatures([
          {
            signerId: vector.signerId,
            level: vector.name,
            signature: fromHex(vector.signature),
          },
        ]);
        expect(toHex(value.toXdr())).toBe(vector.signatureScValXdr);
      });
    });
  }

  it("signs an authorization entry over the vector payload", async () => {
    const vector = vectors.vectors[1]!;
    const keypair = keypairFromSeed(vector.name, fromHex(vector.seed));
    const entry = await signAuthEntry(
      vectorEntry(contractId(1)),
      [
        {
          signerId: vector.signerId,
          signer: {
            level: keypair.level,
            publicKey: keypair.publicKey,
            sign: (p) => signPayload(p, keypair, { deterministic: true }),
          },
        },
      ],
      options,
    );
    const credentials = entry.credentials;
    if (credentials.type !== "sorobanCredentialsAddress") throw new Error("credential type");
    expect(credentials.address.signatureExpirationLedger).toBe(options.validUntilLedger);
    expect(toHex(credentials.address.signature.toXdr())).toBe(vector.signatureScValXdr);
  });
});
