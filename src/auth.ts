import {
  Address,
  authorizeEntry,
  buildAuthorizationEntryPreimage,
  hash,
  type xdr,
} from "@stellar/stellar-sdk";
import { encodeSignatures } from "./encode.js";
import { verifyPayload, type PqSigner } from "./sign.js";

/** A signer together with the id it has in the account. */
export interface AccountSigner {
  signerId: number;
  signer: PqSigner;
}

export interface AuthOptions {
  networkPassphrase: string;
  /** Last ledger at which the signature is valid. */
  validUntilLedger: number;
}

/**
 * The 32-byte payload that `__check_auth` receives for `entry`: the hash of the
 * Soroban authorization preimage (network, nonce, expiration, invocation tree,
 * and the address for V2 credentials).
 */
export function authPayload(entry: xdr.SorobanAuthorizationEntry, options: AuthOptions): Uint8Array {
  const preimage = buildAuthorizationEntryPreimage(
    entry,
    options.validUntilLedger,
    options.networkPassphrase,
  );
  return Uint8Array.from(hash(preimage.toXdr()));
}

/** Contract or account address an entry asks to authorize, if it names one. */
export function entryAddress(entry: xdr.SorobanAuthorizationEntry): string | undefined {
  const credentials = entry.credentials;
  switch (credentials.type) {
    case "sorobanCredentialsAddress":
      return Address.fromScAddress(credentials.address.address).toString();
    case "sorobanCredentialsAddressV2":
      return Address.fromScAddress(credentials.addressV2.address).toString();
    case "sorobanCredentialsAddressWithDelegates":
      return Address.fromScAddress(
        credentials.addressWithDelegates.addressCredentials.address,
      ).toString();
    default:
      return undefined;
  }
}

/**
 * Returns a copy of `entry` signed for a `pq-account`. Each signature is checked
 * locally before it is placed in the entry, so a misconfigured KMS fails here
 * rather than on chain.
 */
export async function signAuthEntry(
  entry: xdr.SorobanAuthorizationEntry,
  signers: AccountSigner[],
  options: AuthOptions,
): Promise<xdr.SorobanAuthorizationEntry> {
  if (entryAddress(entry) === undefined) {
    throw new Error("entry uses source-account credentials; there is nothing to sign");
  }
  return authorizeEntry(
    entry,
    async (_preimage, payload) => {
      const signatures = await Promise.all(
        signers.map(async ({ signerId, signer }) => {
          const signature = await signer.sign(Uint8Array.from(payload));
          if (!verifyPayload(signature, payload, signer.level, signer.publicKey)) {
            throw new Error(`signer ${signerId} returned a signature that does not verify`);
          }
          return { signerId, level: signer.level, signature };
        }),
      );
      return { signatureScVal: encodeSignatures(signatures) };
    },
    options.validUntilLedger,
    options.networkPassphrase,
  );
}

/**
 * Signs every entry that belongs to `account` and leaves the others untouched.
 * Throws if no entry belongs to the account.
 */
export async function signAccountEntries(
  entries: xdr.SorobanAuthorizationEntry[],
  account: string,
  signers: AccountSigner[],
  options: AuthOptions,
): Promise<xdr.SorobanAuthorizationEntry[]> {
  let signed = 0;
  const result = await Promise.all(
    entries.map(async (entry) => {
      if (entryAddress(entry) !== account) return entry;
      signed += 1;
      return signAuthEntry(entry, signers, options);
    }),
  );
  if (signed === 0) {
    throw new Error(`no authorization entry for account ${account}`);
  }
  return result;
}
