# Security Policy

## Reporting a vulnerability

Do not disclose signing keys, tokens, or exploitable details in public issues. Contact the repository owner privately through GitHub's private vulnerability reporting mechanism, if enabled, or another trusted private channel.

## Secret-handling rules

- Never commit private keys, PATs, recovery codes, or secret values.
- Never paste secret values into issues, pull requests, logs, or chat.
- Store the Ed25519 private key only as a repository Actions secret in this isolated signer repository during the initial free-tier design.
- Restrict write access to this repository to the minimum number of trusted maintainers.
- Treat all candidate artifacts and metadata from MysticOS as untrusted until independently validated.
