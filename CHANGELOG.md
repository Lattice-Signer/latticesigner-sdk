# Changelog

## [Unreleased]

### Fixed

- `prepareWithPqAuth` bounded transactions by the local clock (`setTimeout(120)`), so they were
  rejected as `txTOO_LATE` when the computer's clock was behind the network. Transactions now carry
  ledger bounds that end with the authorization (`validForLedgers`, default 60). Pass
  `timeoutSeconds` to use the clock instead.

### Added

- ML-DSA-44/65 keys and signing, authorization entry signing, `ScVal` encoding,
  operation builders and `prepareWithPqAuth` with resource estimates.
