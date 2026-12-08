import { xdr } from "@stellar/stellar-sdk";
import { LEVELS, type MlDsaLevel } from "./keys.js";

/** One entry of the `Vec<PqSignature>` that `pq-account` verifies. */
export interface PqSignatureInput {
  /** Signer id registered in the account. */
  signerId: number;
  level: MlDsaLevel;
  signature: Uint8Array;
}

// Soroban encodes a `#[contracttype]` struct as a map with symbol keys in
// ascending order, and an enum with explicit integer values as a u32.
function struct(fields: [string, xdr.ScVal][]): xdr.ScVal {
  return xdr.ScVal.scvMap(
    fields.map(([name, val]) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(name), val })),
  );
}

/** Encodes a signer kind as the contract's `SignerKind`. */
export function encodeKind(level: MlDsaLevel): xdr.ScVal {
  return xdr.ScVal.scvU32(LEVELS[level].kind);
}

/** Encodes the `signature` field of an authorization entry for `pq-account`. */
export function encodeSignatures(signatures: PqSignatureInput[]): xdr.ScVal {
  if (signatures.length === 0) {
    throw new RangeError("at least one signature is required");
  }
  const seen = new Set<number>();
  return xdr.ScVal.scvVec(
    signatures.map(({ signerId, level, signature }) => {
      if (!Number.isInteger(signerId) || signerId < 0 || signerId > 0xffffffff) {
        throw new RangeError(`invalid signer id: ${signerId}`);
      }
      if (seen.has(signerId)) {
        throw new RangeError(`signer id ${signerId} appears twice`);
      }
      seen.add(signerId);
      if (signature.length !== LEVELS[level].signatureLength) {
        throw new RangeError(`${level} signature must be ${LEVELS[level].signatureLength} bytes`);
      }
      return struct([
        ["sig", xdr.ScVal.scvBytes(signature)],
        [
          "signer",
          struct([
            ["id", xdr.ScVal.scvU32(signerId)],
            ["kind", encodeKind(level)],
          ]),
        ],
      ]);
    }),
  );
}
