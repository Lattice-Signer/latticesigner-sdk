# Contributing

1. Pick an issue (see `docs/wave-issues.md`) and ask to be assigned.
2. Keep the change focused; use Conventional Commits.
3. Before opening a pull request:

```sh
npm ci
npm run typecheck && npm run lint && npm test && npm run build
```

4. Write `Closes #<issue>` in the description.

Do not edit `test/vectors/mldsa.json` by hand: regenerate it in
`latticesigner-contract` and copy it here. Do not implement cryptography; use
maintained libraries. Never commit keys or seeds.
