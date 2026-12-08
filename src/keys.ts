import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa44, ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

/** ML-DSA parameter sets supported by the Lattice Signer contracts. */
export type MlDsaLevel = "ml-dsa-44" | "ml-dsa-65";

/** On-chain `SignerKind` discriminants and FIPS 204 sizes in bytes. */
export const LEVELS = {
  "ml-dsa-44": { kind: 0, publicKeyLength: 1312, signatureLength: 2420 },
  "ml-dsa-65": { kind: 1, publicKeyLength: 1952, signatureLength: 3309 },
} as const;

/** Length of the seed from which a key pair is derived (FIPS 204 `xi`). */
export const SEED_LENGTH = 32;

export interface PqKeypair {
  readonly level: MlDsaLevel;
  readonly publicKey: Uint8Array;
  /** Expanded FIPS 204 secret key. Never send it anywhere. */
  readonly secretKey: Uint8Array;
}

/** The underlying `@noble/post-quantum` implementation for a level. */
export function algorithm(level: MlDsaLevel) {
  switch (level) {
    case "ml-dsa-44":
      return ml_dsa44;
    case "ml-dsa-65":
      return ml_dsa65;
    default:
      throw new TypeError(`unsupported ML-DSA level: ${String(level)}`);
  }
}

/**
 * Derives a key pair from a 32-byte seed. The same seed and level always give
 * the same keys, so the seed is all that needs to be backed up. Treat it as a
 * private key.
 */
export function keypairFromSeed(level: MlDsaLevel, seed: Uint8Array): PqKeypair {
  if (seed.length !== SEED_LENGTH) {
    throw new RangeError(`seed must be ${SEED_LENGTH} bytes, got ${seed.length}`);
  }
  const { publicKey, secretKey } = algorithm(level).keygen(seed);
  return { level, publicKey, secretKey };
}

/** Returns a fresh random seed from the platform CSPRNG. */
export function generateSeed(): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(SEED_LENGTH));
}

/** Generates a new random key pair. */
export function generateKeypair(level: MlDsaLevel = "ml-dsa-65"): PqKeypair {
  return keypairFromSeed(level, generateSeed());
}

/**
 * Key id used by the `mldsa-verifier` contract (OpenZeppelin smart accounts):
 * `sha256(kind || public_key)`.
 */
export function verifierKeyId(level: MlDsaLevel, publicKey: Uint8Array): Uint8Array {
  const { kind, publicKeyLength } = LEVELS[level];
  if (publicKey.length !== publicKeyLength) {
    throw new RangeError(`${level} public key must be ${publicKeyLength} bytes`);
  }
  const preimage = new Uint8Array(1 + publicKey.length);
  preimage[0] = kind;
  preimage.set(publicKey, 1);
  return sha256(preimage);
}
