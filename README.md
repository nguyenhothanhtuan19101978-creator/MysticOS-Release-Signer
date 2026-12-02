# MysticOS Release Signer

Isolated Ed25519 release signing and verification for MysticOS.

## Security boundary

This repository is the only repository intended to hold the release-signing workflow and the Ed25519 private key as a repository-level GitHub Actions secret. The MysticOS build repository must never contain the private key. The selected model is Option A: Repo B repository secrets, not Environment secrets or external KMS/HSM.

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

## Selected key-custody model

Use Repo B repository-level GitHub Actions secrets:

- `MYSTICOS_RELEASE_SIGNING_PRIVATE_KEY_PEM` — Ed25519 PKCS#8 private key.
- `MYSTICOS_SOURCE_REPO_READ_TOKEN` — fine-grained, read-only token limited to the MysticOS source repository.

Use reviewed repository variables for the source repository, allowed candidate workflow and signing key ID. Keep the trusted public keyring in Repo B as public trust material. Never configure signing secrets in Repo A.

Repository-level secrets can be referenced by any workflow in Repo B that has access to them. They are not isolated to one workflow and do not provide an Environment approval gate. This limitation is accepted in Option A. Keep Repo B minimal, restrict write access, avoid untrusted-trigger workflows and review every workflow change. Do not claim HSM-equivalent custody or GitHub-enforced two-person approval.

Never paste private keys, PATs or other credentials into chat, commits, issues, logs or artifacts.

### Integrity and provenance schema v2

The candidate contract now uses a dist-wide integrity inventory:

- **dist/mysticos-build-integrity.json** has schemaVersion 2, algorithm sha256, sourceRevision, coverage, and files.
- coverage is exactly { root: "dist", excludes: ["mysticos-build-integrity.json", "mysticos-build-provenance.json"], fileCount }.
- Each files[] entry is exactly { file, hash, bytes }; file is a normalized relative path beneath dist/, hash is sha256:<64 lowercase hex>, and bytes is the exact byte length.
- The inventory recursively includes every regular file beneath dist/, including nested directories, JS, CSS, SVG, fonts, images, JSON, text and binary files. It rejects symlinks and non-regular filesystem entries.
- The integrity and provenance JSON files are the only excluded files: integrity cannot hash itself, and provenance binds the exact integrity-manifest bytes. No other emitted file is excluded.
- **dist/mysticos-build-provenance.json** is schema v2 (mysticos-build-provenance-v2) and binds the manifest digest plus verifiedFileCount.
- Repo B accepts only schema v2, validates every listed file's digest and byte count, then compares the manifest set with every regular file in the archive's dist/ tree. Missing, extra, duplicate, unsafe, case-colliding, symlink and special-file entries fail closed.

The detached Ed25519 release-attestation envelope and signing context remain v1 for compatibility; the signed provenance payload is now v2. This schema upgrade does not create a release tag or sign/publish an artifact. Existing v1 candidate artifacts are intentionally rejected by the new intake validator.

## Current status

Candidate intake validator enforces integrity/provenance schema v2 and complete regular-file coverage for dist/. Repo B CI passed all 13 validator tests on main. Real Repo A candidate-artifact intake remains unverified. No signing workflow, private key, PAT, or production trust anchor is configured; the signer is not operational. Do not add secrets until intake validation, the signing job, independent verification, negative tests and collaborator/workflow review are complete. Do not treat the repository as operational until the staged implementation and negative tests have passed.

## P5 implementation order

1. Complete Repo A CI validation and record the successful candidate-workflow run.
2. Implement Repo B candidate intake and independent validation without the private-key secret.
3. Port the minimum Ed25519 signing implementation while preserving the existing MysticOS attestation and verifier contract.
4. Add a separate fresh-runner verification job and required negative tests.
5. Review Repo B collaborators and all workflows that can access repository secrets.
6. Only then configure the read-only source token and signing private-key secret.
7. Run an approved pre-release dry-run and retain workflow/artifact evidence.

No release tag is authorized by this README update. No signed artifact or operational success is claimed.

See the MysticOS architecture document:
[MYSTICOS_TWO_REPOSITORY_ED25519_SIGNING_ARCHITECTURE.md](https://github.com/nguyenhothanhtuan19101978-creator/MysticOS/blob/main/ui/command-center/docs/release/MYSTICOS_TWO_REPOSITORY_ED25519_SIGNING_ARCHITECTURE.md)
