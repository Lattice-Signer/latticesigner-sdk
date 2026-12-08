import { readFileSync } from "node:fs";
import { Address, xdr } from "@stellar/stellar-sdk";

export interface Vectors {
  context: string;
  auth: {
    networkPassphrase: string;
    nonce: string;
    signatureExpirationLedger: number;
    invocationXdr: string;
    payload: string;
  };
  vectors: {
    name: "ml-dsa-44" | "ml-dsa-65";
    kind: number;
    signerId: number;
    seed: string;
    publicKey: string;
    signature: string;
    signatureScValXdr: string;
  }[];
}

export const vectors = JSON.parse(
  readFileSync(new URL("./vectors/mldsa.json", import.meta.url), "utf8"),
) as Vectors;

export const fromHex = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
export const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

export const contractId = (fill: number) =>
  Address.contract(Buffer.alloc(32, fill)).toString();

/** An unsigned entry asking `account` to authorize the vector invocation. */
export function vectorEntry(account: string): xdr.SorobanAuthorizationEntry {
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
      new xdr.SorobanAddressCredentials({
        address: new Address(account).toScAddress(),
        nonce: BigInt(vectors.auth.nonce),
        signatureExpirationLedger: 0,
        signature: xdr.ScVal.scvVoid(),
      }),
    ),
    rootInvocation: xdr.SorobanAuthorizedInvocation.fromXdr(
      Buffer.from(vectors.auth.invocationXdr, "hex"),
    ),
  });
}
