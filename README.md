# Vapor Build Cache Server

Vapor Build Cache owns signed Cargo target-directory snapshots used to seed
developer workspaces and ephemeral CI builds. Both use the same snapshot
contract and Vapor restore path. It is not a shared compiler-invocation cache
such as `sccache`, and it does not run or provision native builders. It never
stores source checkouts, secrets, Loo Cast files, or Mad Max game content. Platform
composes its API and admin router and owns build-operation orchestration;
Artifact Server remains responsible for Vapor application release archives.

The first supported targets are `x86_64-unknown-linux-gnu` and
`x86_64-pc-windows-gnullvm`. A snapshot is served only to the currently
supported client release, and its `Vapor.lock` hash, toolchain-lock hash,
build host, recipe, and stable builder-environment digest must match the
current server configuration. The signed producer release is provenance, so a
new rolling client can reuse the current snapshot when those build inputs
remain compatible. Older clients cannot select historical generations.
Snapshot manifest schema 2 also binds the stable build-host triple and records
the signed source-manifest digest for provenance; see
[`docs/snapshot-manifest-v2.md`](docs/snapshot-manifest-v2.md).

## Routes

When composed, public routes live under `/api/build-cache/`:

- `GET /v1/status` reports target configuration and whether a current snapshot
  exists, without exposing server paths or credentials.
- `GET /v1/targets/{target}/current/manifest.json` and `.sig` serve current
  signed metadata after exact client/lock checks.
- `GET /v1/targets/{target}/current/snapshot.tar.zst` streams the matching
  archive after the same checks. The manifest returns its quoted digest as a
  strong `ETag`; signature and archive reads require that value in `If-Match`
  and return `412` if promotion changed the current generation. Archive reads
  coordinate with promotion and cleanup until streaming completes.
- `GET /admin/build-cache` is a root-authorized read-only target inventory.
- Internal operation and candidate routes are blocked by both Caddy templates
  and also require the private VPS orchestrator token when reached over the
  loopback interface.

The internal orchestrator API issues a short-lived, one-use ticket for one
supported host/target pair and caller-supplied operation ID. It pins the
complete expected manifest identity and signing public key at issuance. The
ticket is in memory and is lost on service restart; it is upload authorization,
not a durable build-job record. Candidate uploads carry a signed manifest and
stream the archive to staging. The service verifies the ticket-pinned identity,
Ed25519 signature, exact archive size and SHA-256 before atomically switching
the target's current pointer. The atomic pointer includes the
operation ID and promotion time, so the admin inventory can identify the last
successful promotion without a separate, potentially inconsistent audit file.
It does not preserve prior snapshot generations or failed candidate/job history.
A rejected candidate leaves the prior pointer unchanged.

## Configuration

`VAPOR_BUILD_CACHE_ROOT` defaults to `/var/lib/vapor-server/build-cache`;
`VAPOR_BUILD_CACHE_BIND` defaults to `127.0.0.1:7117`. Exact rolling identities
and trusted snapshot public-key details are read from the `VAPOR_BUILD_CACHE_*`
environment values. Missing lock or signing configuration keeps the service
healthy but reports snapshots unavailable; it never falls back to a local
client build.

The Build Cache service stores only the trusted key ID and Ed25519 public key;
it never reads the private half. A future isolated, protected snapshot-signing
job owns a dedicated private key, separate from App Release signing and VPS SSH
identities. Vapor trusts its public half through authenticated Vapor release
metadata. Builder and Platform orchestration jobs do not receive the private
key. The deployment scripts do not yet provision the public key, and no signer
or target snapshot is configured. Until that trust is wired end to end, the
service remains unavailable for snapshot promotion. The current service API
has no browser upload, user-selected generation, or snapshot deletion route.
