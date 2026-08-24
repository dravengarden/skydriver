<div align="center">
  <img src="assets/branding/skydriver-mark.png" alt="Skydriver logo" width="144" height="144">
  <h1>Skydriver</h1>
  <p><strong>Encrypted, verifiable storage—without putting your file bodies through a control-plane proxy.</strong></p>
  <p>
    <a href="https://dravengarden.github.io/skydriver/">Website</a> ·
    <a href="docs/INDEX.md">Documentation</a> ·
    <a href="docs/architecture.md">Architecture</a> ·
    <a href="CONTRIBUTING.md">Contributing</a> ·
    <a href="SECURITY.md">Security</a>
  </p>
</div>

Skydriver is a secure virtual filesystem for moving complete files across
cloud storage providers. A Rust control plane authorizes and coordinates each
operation; payload bytes travel directly between the client and a compiled
storage driver.

Every upload, download, and synchronization is authenticated end to end with
immutable versions, AES-256-GCM framing, SHA-256 Merkle identity, bounded
recovery, and fail-closed publication rules.

> [!IMPORTANT]
> Skydriver is under active development. Protocol and deployment changes are
> documented, tested, and versioned, but compatibility guarantees should be
> evaluated before production adoption.

## Why Skydriver

| Principle | Contract |
|---|---|
| Direct data path | File bodies move between clients and storage drivers; the Worker never relays payload bytes. |
| Complete objects | One input file remains one complete provider object at every location. |
| Verifiable bytes | Downloads verify ranges, encoded identity, authenticated decryption, plaintext length, and the final Merkle root. |
| Immutable history | Every content change creates a new immutable version; publication moves metadata pointers atomically. |
| Provider-neutral core | Canonical integrity, crypto, and catalog proofs live in a portable, I/O-free Rust kernel. |
| Bounded recovery | Transfers resume from integrity-protected journals without persisting payload bytes or credentials. |

## Architecture

Skydriver has exactly two product components:

1. a Rust control plane on Cloudflare Workers, D1, and R2, with a React
   operator console; and
2. a canonical Rust client core used by the filesystem CLI, management CLI,
   applications, and native/WASM acceptance tests.

```text
                           metadata · grants · receipts
                     ┌─────────────────────────────────┐
                     │                                 ▼
┌──────────────┐     │                         ┌───────────────────┐
│   Skydriver  │─────┘                         │ Rust control plane│
│ client / SDK │                               │ Workers · D1 · R2│
└──────┬───────┘                               └───────────────────┘
       │
       │ encrypted complete-object payload · direct transfer
       ▼
┌──────────────────────────────────────────────────────────────────┐
│ Local filesystem · Aliyun Drive Open · Cloudflare R2 · AWS S3   │
└──────────────────────────────────────────────────────────────────┘
```

The portable `skydriver-sdk-core` is the correctness kernel. It has no
filesystem, network, async-runtime, database, provider, CLI, or UI dependency.
Transport orchestration belongs to `skydriver-client`; authorization and
transaction orchestration belong to the Worker.

Read [`docs/requirements.md`](docs/requirements.md) for the normative product
contract and [`docs/architecture.md`](docs/architecture.md) for the complete
architecture map.

## Storage drivers

All product drivers are compiled Rust adapters selected through a closed,
typed registry. Server data can select a supported adapter version but cannot
load executable code.

| Driver | Direct transfer | Complete-object contract |
|---|---:|---:|
| Local filesystem | Yes | Yes |
| Aliyun Drive Open | Yes | Yes |
| Cloudflare R2 | Yes | Yes |
| AWS S3 | Yes | Yes |

Capability gaps produce explicit, correctness-preserving fallbacks. They never
weaken verification or turn partial transport units into VFS objects.

## Quick start

### Requirements

- Git
- Nix with flakes enabled

Enter the pinned development environment and run the fast deterministic gate:

```bash
git clone https://github.com/dravengarden/skydriver.git
cd skydriver
nix develop -c just verify-fast
```

Build the filesystem and operator CLIs:

```bash
nix build
./result/bin/skydriver --help
./result/bin/skydriverctl --help
```

The default package contains both binaries:

- `skydriver` — filesystem-like list, stat, mkdir, put, get, sync, remove,
  and rename operations;
- `skydriverctl` — JSON-first operator configuration and diagnostics using the
  same authoritative server validation contract as the web console.

## CLI example

Filesystem operations require a control-plane URL and an attenuated VFS token:

```bash
export SKYDRIVER_CONTROL_URL='https://skydriver.example'
export SKYDRIVER_VFS_TOKEN='<attenuated bearer token>'

skydriver put ./release.tar.zst /releases/release.tar.zst \
  --idempotency-key release-2026-08-24

skydriver get /releases/release.tar.zst ./release.tar.zst

skydriver sync /releases ./local-releases \
  --maximum-concurrency 4 \
  --maximum-file-concurrency 4
```

Never place tokens or provider credentials in command arguments, source,
fixtures, logs, or commit messages. Follow the secret-input contracts in the
operator documentation.

## Repository layout

```text
crates/skydriver-sdk-core/          portable integrity, crypto, and catalog kernel
crates/skydriver-driver-contract/   shared typed driver vocabulary
crates/skydriver-client/            native I/O, transfer, recovery, and publication
crates/skydriver-cli/               skydriver and skydriverctl binaries
crates/skydriver-metadata-cache/    bounded local metadata acceleration

control-plane/                      Rust Worker, D1 migrations, scripts, and tests
web/                                React operator console

docs/                               normative contracts and architecture
tests/                              architecture and integration gates
testdata/                           language-neutral golden vectors

driver/ · transfer/ · vfs/          narrow Go conformance oracles
site/                               zero-dependency project website
```

Rust is the only product implementation. The retained Go packages are
conformance oracles; architecture tests prevent them from becoming a second
SDK or CLI.

## Verification

The Nix shell pins Rust, Go, Node, pnpm, Wrangler, security, formatting, and
test tooling.

| Command | Purpose |
|---|---|
| `just verify-fast` | Format, Clippy, nextest, web checks, and architecture boundaries |
| `just verify` | Full authoritative repository gate |
| `just test` | Protocol, Worker, Rust, Go, and web tests |
| `just dependencies` | License, advisory, ban, and unused-dependency checks |
| `just secrets-check` | Scan the repository with Gitleaks |
| `just performance-acceptance` | Deterministic scaling acceptance with measured output |
| `just site-check` | Validate website files and local references |

Live-provider tests are opt-in and require an explicit endpoint plus a
short-lived test token. No deployment URL or credential is embedded in their
defaults.

## Security

Please report vulnerabilities privately through a
[GitHub security advisory](https://github.com/dravengarden/skydriver/security/advisories/new).
Do not open a public issue for an unpatched vulnerability. See
[`SECURITY.md`](SECURITY.md) for the reporting and secret-exposure procedure.

## Contributing

Focused contributions are welcome. Preserve the complete-object and
fail-closed correctness contracts, update normative documentation with wire
changes, and include focused regression coverage.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) before submitting a change.

## License

Skydriver is licensed under the [Apache License 2.0](LICENSE).
