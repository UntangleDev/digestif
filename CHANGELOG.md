# Changelog

## 0.5.0 — 2026-12-08

### Added

- Exposed `Digestif.no_user_verify/1` and `Digestif.Hasher.no_user_verify/3`
  (with optional `legacy_hashers`, defaulting to `[]`) for unknown-user timing
  defence, enforcing a literal `false` return contract.
- Added optional `:dummy_costs` option on `Digestif.Argon2id` (validated within
  `:verification_budget` and distinct from the configured cost) to execute an
  identical multiset of power-of-two Argon2id cost profiles on unknown-user and
  wrong-password failures during cost migrations.
- Exposed `Digestif.password_byte_limit/0` returning the effective maximum
  password byte length accepted by the configured primary hasher.
- Added `Digestif.validate_config/0` returning `:ok | {:error, %ArgumentError{}}`
  for explicit startup configuration validation.
- Added lightweight `:telemetry` span events (`[:digestif, :hash | :verify |
  :no_user_verify, :start | :stop | :exception]`) with non-sensitive metadata
  and redacted `:exception` reasons and stacktrace arities (adds `:telemetry`
  as a runtime dependency).

### Changed

- Aligned failed-login verification work during migrations: on failure,
  `Digestif.verify?/2` and `Digestif.Hasher.verify_with_hashers/4` now run
  `no_user_verify/2` sequentially for all other configured hashers, matching
  `Digestif.no_user_verify/1` and `Digestif.Hasher.no_user_verify/3`;
  `Digestif.PBKDF2` and `Digestif.Bcrypt` pad failed verifications of weaker
  stored hashes up to `:iterations` / `2^:log_rounds` rounds; and
  `Digestif.Argon2id` executes unmatched configured dummy profiles on failure.
- **Breaking:** Enforced a defensive 4,096-byte password ceiling across
  `Digestif.hash/1`, `Digestif.Hasher`, and bundled adapters (`hash` raises
  `ArgumentError` above `Digestif.password_byte_limit/0`; verification fails
  closed through the selected hasher's dummy work).
- **Breaking:** `Digestif.Hasher.password_byte_limit/1` now always returns an
  effective `pos_integer()` cap (`min(algorithm limit, 4096)`) rather than
  `nil`.
- **Breaking:** `Digestif.Bcrypt` `hash/2` now raises `ArgumentError` on
  passwords longer than 72 bytes or containing NUL bytes (`<<0>>`) instead of
  silently truncating them.
- **Breaking:** `Digestif.Bcrypt` `:max_cost` now defaults to the configured
  `:log_rounds` instead of `16`, matching `Digestif.Argon2id` and
  `Digestif.PBKDF2`. Applications verifying legacy bcrypt hashes with a cost
  higher than `:log_rounds` must configure `:max_cost` explicitly or those
  logins will fail closed.
- Standardised `needs_rehash?/2` across `Digestif.PBKDF2` and
  `Digestif.Bcrypt` to match `Digestif.Argon2id`: stored hashes stronger than
  the configured cost (within the verification budget) now return `false`
  rather than being downgraded.
- `Digestif.Argon2id.needs_rehash?/2` and `Digestif.PBKDF2.needs_rehash?/2`
  now flag stored hashes with short salts (< 16 bytes) or short Argon2id tags
  (< 32 bytes) for rehashing.
- Narrowed the `c:Digestif.Hasher.validate_options!/1` contract to require
  raising `ArgumentError` to reject options; custom hashers raising other
  exceptions will now propagate out of `Digestif.validate_config/0` instead of
  returning `{:error, _}`.

### Fixed

- Raised sanitized `ArgumentError`s on non-binary inputs to password-accepting
  functions instead of `FunctionClauseError` (preventing plaintext passwords
  from leaking into stacktraces), and stopped inspecting invalid custom
  `hash/2` return values.
- Validated the full 60-byte bcrypt grammar (`04`..`31` cost and 53-character
  Base64 body) in `Digestif.Bcrypt` so malformed hashes and costs below `4`
  execute dummy work rather than fast-returning from `bcrypt_elixir`.
- Bounded `$2b$`/`$2y$` passwords to 72 bytes before calling `bcrypt_elixir`
  in `Digestif.Bcrypt` `verify/3` (preventing 16× BEAM heap amplification from
  `:binary.bin_to_list/1`) and refused `$2a$` inputs of 255 bytes or more via
  dummy work to prevent `bcrypt_elixir`'s 8-bit key-length wraparound.
- Hardened `Digestif.Hasher` validation to check `algorithm_aliases/0`
  unconditionally (preventing alias collisions when a primary omits
  `algorithm/0`), require keyword-list options, and validate `primary_hasher`
  in `Digestif.Hasher.needs_rehash?/3`.
- Stopped `Digestif.Bcrypt.needs_rehash?/2` from recommending a legacy-prefix
  (`$2a$` / `$2y$`) replacement when a verified hash within `:max_cost` has a
  cost above `:log_rounds`, preventing automatic format upgrades from
  downgrading the stored bcrypt work factor.
- Enforced full canonical PHC format parsing in `Digestif.Argon2id` (rejecting
  embedded NUL bytes, trailing payloads, and leading-zero parameters at
  preflight) and surfaced native libargon2 memory-allocation and threading
  failures instead of masking them as wrong passwords.

## 0.4.2 — 2026-08-12

### Fixed

- Rejected non-boolean custom `verify/3` results instead of treating truthy
  return values as successful authentication.

## 0.4.1 — 2026-07-27

### Changed

- Added the GitHub repository to the Hex package metadata.
- Removed unrelated project-history references from the PBKDF2 documentation
  and tests while retaining generic malformed-alphabet coverage.
- Corrected the copyright holder in `LICENSE`.

## 0.4.0 — 2026-07-27

### Changed

- Replaced `pbkdf2_elixir` with OTP `:crypto.pbkdf2_hmac/5`. Existing
  canonical `$pbkdf2-sha256$` hashes with non-empty salts, 32-byte digests,
  and costs within the configured verification budget remain verifiable.
- Removed the `Digestif.PBKDF2` `:backend` option. PBKDF2 now has one
  implementation and requires no optional dependency.
- Made PBKDF2 stored encodings canonical: salt and digest segments reject
  padding, non-adapted alphabet characters, and non-zero trailing Base64 bits;
  round counts reject leading zeroes.
- Missing users and malformed PBKDF2 hashes now derive dummy work from the
  supplied password through OTP `:crypto`.

Earlier releases predate this changelog. Their source history and tags remain
the authoritative record.
