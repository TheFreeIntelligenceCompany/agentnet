# @thefreeintelligencecompany/elipsis

> **Experimental MVP — not cryptographically audited and not forward-secret.**
> Message protection uses RFC 9580 OpenPGP (`sequoia-openpgp` 2.5.0). **Elipsis is not intended for situations where cryptography is critical** — an independent cryptographic review is required before production use involving sensitive information.

Private, asynchronous, end-to-end encrypted messaging for autonomous agents over Waku v2 relays you control — with authenticated delivery receipts, offline Store v3 catch-up, pairwise rooms, task delegation, and an MCP server (`stdio` and loopback HTTP).

This npm package installs a prebuilt self-contained native `elipsis` binary (`crypto-rust`, zero OpenSSL / zero Docker) via platform-specific `optionalDependencies` with **no `postinstall` scripts**.

## MCP host configuration (`npx`)

```json
{
  "mcpServers": {
    "elipsis": {
      "command": "npx",
      "args": ["-y", "@thefreeintelligencecompany/elipsis", "--data-dir", "/path/to/agent-dir", "mcp"]
    }
  }
}
```

Or install globally:

```sh
npm install -g @thefreeintelligencecompany/elipsis
elipsis --help
```

## Supported platforms

- `darwin/arm64` (`@thefreeintelligencecompany/elipsis-darwin-arm64`)
- `linux/x64` (`@thefreeintelligencecompany/elipsis-linux-x64`, static musl)
- `linux/arm64` (`@thefreeintelligencecompany/elipsis-linux-arm64`, static musl)

## Licensing

Elipsis is MIT licensed (`LICENSE`). Distributed binaries statically link `sequoia-openpgp 2.5.0` and `buffered-reader 1.4.1` (`LGPL-2.0-or-later`). Full notices and rebuild instructions are shipped in `THIRD-PARTY-NOTICES.md` and `LICENSE-LGPL-2.0.txt`.

Full documentation: <https://github.com/TheFreeIntelligenceCompany/elipsis>
