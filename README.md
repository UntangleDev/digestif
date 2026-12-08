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
    {:digestif, "~> 0.5"}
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

### Failed-login timing during migration

On a failed `verify?/2` (wrong password, malformed/over-budget hash, or
oversized password), Digestif runs `no_user_verify/2` sequentially for every
other configured hasher (`:hasher` and `:legacy_hashers`), and
`Digestif.no_user_verify/1` runs dummy work across the entire configured set.
Successful verifications return immediately without running extra dummy hashers
and still report `needs_rehash?/1` for legacy hashes.

Within a single algorithm:

- `Digestif.PBKDF2` derives the remaining `(:iterations - rounds)` dummy rounds
  when verification fails on a hash below `:iterations`.
- `Digestif.Bcrypt` runs dummy Blowfish work at `cost..(:log_rounds - 1)` when
  verification fails on a hash below `:log_rounds`, bringing total rounds to
  `2^:log_rounds`.
- `Digestif.Argon2id` accepts `:dummy_costs` (power-of-two profiles bounded by
  `:verification_budget`) so failed logins and `no_user_verify` execute the same
  multiset of Argon2id cost profiles during a cost migration:

```elixir
config :digestif,
  hasher: {Digestif.Argon2id, m_cost: 16, t_cost: 3, dummy_costs: [[m_cost: 15, t_cost: 2]]}
```

When using `Digestif.PBKDF2` or `Digestif.Bcrypt` under `:legacy_hashers`
(where `hash/2` is never called), set `:iterations` or `:log_rounds` equal to
`:max_iterations` or `:max_cost` to align stronger legacy hashes up to the
budget ceiling.

**Guarantees and caller responsibilities:** this aligns bounded cryptographic
work, not exact wall-clock latency — OS scheduling, dirty-CPU queuing,
memory/cache behaviour, per-call setup overhead, database lookups, and network
jitter remain outside Digestif's control. Stronger in-budget hashes above
`:iterations` (PBKDF2), `:log_rounds` (Bcrypt), or outside `:dummy_costs`
(Argon2id) still perform more work than the primary dummy cost, and undeclared
weaker Argon2id hashes (including non-power-of-two memory settings) execute
their stored work plus the configured dummy profile(s). Callers must still call
`Digestif.no_user_verify/1` (or `Digestif.Hasher.no_user_verify/3` with the same
`legacy_hashers` list) for unknown and passwordless accounts, return identical
errors without extra single-branch side effects, rate-limit login attempts for
the combined failed-login CPU occupancy (dummy work runs sequentially, so peak
Argon2id native memory stays bounded by the largest single profile), and remove
`:legacy_hashers` and `:dummy_costs` entries once migration completes. See
`Digestif.Hasher` for full details.

Call `:ok = Digestif.validate_config()` in your application's
`Application.start/2` so configuration mistakes fail at boot rather than at
the first login.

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

# When no user or stored hash exists, pass the same `legacy` list so
# unknown-user dummy work matches failed-login verification work:
Digestif.Hasher.no_user_verify(password, primary, legacy)
#=> false
```

## Telemetry

Digestif emits `:telemetry` span events (`[:digestif, :hash | :verify | :no_user_verify, :start | :stop | :exception]`) with non-sensitive metadata (`algorithm`, `legacy?`, `outcome`) and redacted `:exception` reasons and stacktrace arities. Passwords, stored hashes, salts, and digests are never included in telemetry events (note that re-raised exceptions themselves still carry standard BEAM details). See `Digestif` module documentation for exact entry points and event shapes.

## License

MIT
