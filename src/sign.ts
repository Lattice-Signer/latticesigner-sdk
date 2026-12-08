import { algorithm, LEVELS, type MlDsaLevel, type PqKeypair } from "./keys.js";

/** FIPS 204 context string. Must equal `CONTEXT` in the contracts. */
export const CONTEXT = "latticesigner:v1";

const contextBytes = (): Uint8Array => new TextEncoder().encode(CONTEXT);

/**
 * Anything that can produce an ML-DSA signature over a 32-byte authorization
 * payload. Implement this to keep keys in a KMS, HSM or wallet. The
 * implementation must use pure ML-DSA with {@link CONTEXT} as the context.
 */
export interface PqSigner {
  readonly level: MlDsaLevel;
  readonly publicKey: Uint8Array;
  sign(payload: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** Only Soroban authorization payload hashes may be signed. */
function assertPayload(payload: Uint8Array): void {
  if (payload.length !== 32) {
    throw new RangeError(`payload must be a 32-byte hash, got ${payload.length} bytes`);
  }
}

export interface SignOptions {
  /**
   * Use the deterministic FIPS 204 variant. For test vectors only; the default
   * (hedged, randomized) variant is preferred for real keys.
   */
  deterministic?: boolean;
}

/** Signs a 32-byte Soroban authorization payload. */
export function signPayload(
  payload: Uint8Array,
  keypair: PqKeypair,
  options: SignOptions = {},
): Uint8Array {
  assertPayload(payload);
  return algorithm(keypair.level).sign(payload, keypair.secretKey, {
    context: contextBytes(),
    ...(options.deterministic ? { extraEntropy: false as const } : {}),
  });
}

/** Verifies a signature made by {@link signPayload}. */
export function verifyPayload(
  signature: Uint8Array,
  payload: Uint8Array,
  level: MlDsaLevel,
  publicKey: Uint8Array,
): boolean {
  assertPayload(payload);
  const sizes = LEVELS[level];
  if (signature.length !== sizes.signatureLength || publicKey.length !== sizes.publicKeyLength) {
    return false;
  }
  return algorithm(level).verify(signature, payload, publicKey, { context: contextBytes() });
}

/** A {@link PqSigner} backed by an in-memory key pair. */
export function createSigner(keypair: PqKeypair): PqSigner {
  return {
    level: keypair.level,
    publicKey: keypair.publicKey,
    sign: (payload) => signPayload(payload, keypair),
  };
}
