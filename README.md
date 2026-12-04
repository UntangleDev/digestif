# Digestif

[![CI](https://github.com/UntangleDev/digestif/actions/workflows/ci.yml/badge.svg)](https://github.com/UntangleDev/digestif/actions/workflows/ci.yml)
[![Hex.pm](https://img.shields.io/hexpm/v/digestif.svg)](https://hex.pm/packages/digestif)
[![HexDocs](https://img.shields.io/badge/hex-docs-blue.svg)](https://hexdocs.pm/digestif)

Digestif is a password-hashing library with a deliberately small application
API and strict resource bounds around stored hashes.

```elixir
hash = Digestif.hash("correct horse battery staple")

Digestif.verify?("correct horse battery staple", hash)
#=> true

Digestif.needs_rehash?(hash)
#=> false

# When no user or stored hash exists, run dummy work to avoid timing leaks:
Digestif.no_user_verify("correct horse battery staple")
#=> false
```

The default is Argon2id with 32 MiB of memory, two iterations, and one lane:

```elixir
def deps do
  [
    {:digestif, "~> 0.4"}
  ]
end
```

> #### CAUTION {: .warning}
>
> Digestif is a work in progress and has not reached a stable 1.0 release.
> The API, configuration, and hash encodings may change without a migration
> path before then. Do not use it in production until a version 1.0 release.

## Configuration

Select one primary hasher in application configuration:

```elixir
config :digestif,
  hasher: {Digestif.Argon2id, []}
```

Set work factors centrally so hashing and verification always share one
validated resource budget:

```elixir
config :digestif,
  hasher: {Digestif.Argon2id, m_cost: 16}
```

Existing hashes can migrate without a flag that accepts arbitrary algorithms.
Declare the exact legacy hashers that may verify:

```elixir
config :digestif,
  hasher: {Digestif.Argon2id, []},
  legacy_hashers: [
    {Digestif.PBKDF2, iterations: 600_000, max_iterations: 1_000_000},
    {Digestif.Bcrypt, log_rounds: 12, max_cost: 16}
  ]
```

After a successful `verify?/2`, `needs_rehash?/1` returns `true` for a legacy
hash. Create and persist a new hash with the primary hasher.

Call `:ok = Digestif.validate_config()` in your application's
`Application.start/2` so configuration mistakes fail at boot rather than at
the first login. See `Digestif.Hasher` for timing considerations while
migrating legacy algorithms or older work factors.

## Algorithms

Argon2id is included by default. `argon2_elixir` is a required compile-time
dependency that builds a native extension, so deployments need a C toolchain
when precompiled artifacts are unavailable — even when configuring PBKDF2 as
the primary hasher. PBKDF2 itself uses OTP `:crypto` and requires no
additional dependency. Bcrypt support is optional; add its backend only when
the application needs to migrate existing bcrypt hashes:

```elixir
{:bcrypt_elixir, "~> 3.0"}
```

Configure `{Digestif.PBKDF2, options}` when PBKDF2 is specifically required.
Bcrypt is primarily for migration because it distinguishes only the first 72
password bytes.

Every bundled adapter:

- validates options before use;
- bounds password byte length (query the active cap with `Digestif.password_byte_limit/0`; bcrypt `hash/2` also rejects NUL bytes);
- bounds encoded-hash length and attacker-controlled verification cost;
- performs configured dummy work for malformed or over-budget hashes;
- emits self-describing hashes; and
- reports when its work factor should be upgraded.

Verification budgets default to the cost used for new hashes. Imported hashes
with higher legitimate costs require an explicit larger budget. See each
adapter's module documentation for the allowed ranges.

### Concurrency and resource limits

Argon2id runs on dirty CPU schedulers and allocates its memory in native C
heap, outside the BEAM's accounting. Peak native memory is therefore roughly
the number of dirty CPU schedulers (`+SDcpu`, one per core by default) times
`2^m_cost` KiB for the largest `m_cost` a call may use — the verification
budget for `verify?/2` (see `Digestif.Argon2id` for default costs). Calls beyond that queue, raising
login latency and delaying every other dirty-CPU NIF on the node. Size the
budget and `+SDcpu` to the node's memory, and rate-limit login attempts to
bound the queue.

## Libraries and multiple policies

The top-level facade uses application configuration for the common single
policy case. Authentication libraries and multi-tenant applications should
pass explicit `{module, options}` tuples through `Digestif.Hasher`:

```elixir
primary = {Digestif.Argon2id, []}
legacy = [{Digestif.PBKDF2, []}]

case Digestif.Hasher.verify_with_hashers(password, stored_hash, primary, legacy) do
  {:ok, selected} ->
    Digestif.Hasher.needs_rehash?(stored_hash, selected, primary)

  :error ->
    false
end
```

## Telemetry

Digestif emits `:telemetry` span events (`[:digestif, :hash | :verify | :no_user_verify, :start | :stop | :exception]`) with non-sensitive metadata (`algorithm`, `legacy?`, `outcome`) and redacted `:exception` reasons and stacktrace arities. Passwords, stored hashes, salts, and digests are never included in telemetry events (note that re-raised exceptions themselves still carry standard BEAM details). See `Digestif` module documentation for exact entry points and event shapes.

## License

MIT
