# Changelog

## Unreleased

### Added

- Exposed `Digestif.no_user_verify/1` and `Digestif.Hasher.no_user_verify/2`
  for unknown-user timing defence, enforcing a literal `false` return
  contract.

### Changed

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

### Fixed

- Raised sanitized `ArgumentError`s on non-binary inputs to password-accepting
  functions instead of `FunctionClauseError` (preventing plaintext passwords
  from leaking into stacktraces), and stopped inspecting invalid custom
  `hash/2` return values.
- Validated the full 60-byte bcrypt grammar (`04`..`31` cost and 53-character
  Base64 body) in `Digestif.Bcrypt` so malformed hashes and costs below `4`
  execute dummy work rather than fast-returning from `bcrypt_elixir`.
- Hardened `Digestif.Hasher` validation to check `algorithm_aliases/0`
  unconditionally (preventing alias collisions when a primary omits
  `algorithm/0`), require keyword-list options, and validate `primary_hasher`
  in `Digestif.Hasher.needs_rehash?/3`.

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
