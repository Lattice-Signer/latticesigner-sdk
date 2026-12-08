# Security policy

This package has **not been audited**. Do not use it to protect real funds.

## Reporting a vulnerability

Report privately through GitHub: *Security* tab, *Report a vulnerability*. Do not
open a public issue. Maintainers aim to acknowledge within a week.

## Notes for integrators

- The seed is a private key. Never log it or send it anywhere.
- `signPayload` accepts only 32-byte hashes. Show users the invocation they are
  authorizing before signing; a hash alone tells them nothing.
- The transaction envelope is still signed with Ed25519 by the fee payer.
- `@noble/post-quantum` has not been independently audited.
