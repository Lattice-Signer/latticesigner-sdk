// Generates a key, signs an authorization entry for a pq-account and verifies it.
// No network, no funds. Run: npm run build && node examples/sign-offline.mjs
import { Address, Networks, xdr } from "@stellar/stellar-sdk";
import {
  authPayload,
  createSigner,
  generateKeypair,
  signAuthEntry,
  transferOperation,
} from "../dist/index.js";

const account = Address.contract(Buffer.alloc(32, 1)).toString();
const token = Address.contract(Buffer.alloc(32, 2)).toString();
const recipient = Address.contract(Buffer.alloc(32, 3)).toString();

const body = transferOperation(token, account, recipient, 10_000_000n).body;
const entry = new xdr.SorobanAuthorizationEntry({
  credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
    new xdr.SorobanAddressCredentials({
      address: new Address(account).toScAddress(),
      nonce: 1n,
      signatureExpirationLedger: 0,
      signature: xdr.ScVal.scvVoid(),
    }),
  ),
  rootInvocation: new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
      body.invokeHostFunctionOp.hostFunction.invokeContract,
    ),
    subInvocations: [],
  }),
});

const options = { networkPassphrase: Networks.TESTNET, validUntilLedger: 1000 };
const keypair = generateKeypair("ml-dsa-65");
const signed = await signAuthEntry(
  entry,
  [{ signerId: 0, signer: createSigner(keypair) }],
  options,
);

console.log("public key bytes:", keypair.publicKey.length);
console.log("payload:", Buffer.from(authPayload(entry, options)).toString("hex"));
console.log("signed entry bytes:", signed.toXdr().length);
