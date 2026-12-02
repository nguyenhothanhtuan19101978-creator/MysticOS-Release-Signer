# MysticOS Release Signer

Isolated Ed25519 release signing and verification for MysticOS.

## Security boundary

This repository is the only repository intended to hold the release-signing workflow and its private signing key as a GitHub Actions repository secret. The MysticOS build repository must never contain the private key.

The signer workflow must:
- be manually dispatched by an authorized maintainer in the initial rollout;
- use a read-only `GITHUB_TOKEN` unless a narrowly scoped permission is demonstrably required;
- never check out or execute candidate-repository code in a job that can access the signing key;
- validate the source repository, successful build workflow run, source ref/SHA, manifest, provenance, asset inventory, and archive contents before signing;
- keep the existing MysticOS Ed25519 signature bytes and attestation/verifier semantics compatible;
- verify the produced signed bundle in a separate job that does not receive the private key.

## Repository layout

- `.github/workflows/` — reviewed signer workflows (not yet deployed)
- `docs/` — operational and security documentation
- `signer/` — minimal signing and verification implementation (to be added)
- `trusted-keys/` — public trust material only; never store private keys here

## Current status

Bootstrap repository created. No signing workflow, private key, PAT, or production trust anchor is configured. Do not treat this repository as operational until the staged implementation and negative tests have passed.

See the MysticOS architecture document:
[MYSTICOS_TWO_REPOSITORY_ED25519_SIGNING_ARCHITECTURE.md](https://github.com/nguyenhothanhtuan19101978-creator/MysticOS/blob/main/ui/command-center/docs/release/MYSTICOS_TWO_REPOSITORY_ED25519_SIGNING_ARCHITECTURE.md)
