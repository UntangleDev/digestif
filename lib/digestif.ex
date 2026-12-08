defmodule Digestif do
  @moduledoc """
  Password hashing with secure defaults and a small public API.

  The common case is deliberately compact:

      hash = Digestif.hash("correct horse battery staple")
      true = Digestif.verify?("correct horse battery staple", hash)
      false = Digestif.needs_rehash?(hash)

  When an account lookup returns no stored hash (for example, an unknown
  user), call `no_user_verify/1` so missing accounts perform the same work
  as a wrong password:

      false = Digestif.no_user_verify("correct horse battery staple")

  Argon2id with 32 MiB of memory, two iterations, and one lane is the
  default. Select a different primary hasher or declare legacy hashers in
  application configuration:

      config :digestif,
        hasher: {Digestif.Argon2id, []},
        legacy_hashers: [{Digestif.PBKDF2, []}]

  PBKDF2 uses OTP `:crypto` and requires no additional dependency. Bcrypt
  requires its optional backend dependency before its adapter can be
  configured.

  `verify?/2` dispatches only to the configured primary hasher and explicit
  legacy hashers. A successful legacy verification is therefore visible to
  `needs_rehash?/1`, allowing the application to replace the stored hash.
  On failure, `verify?/2` and `no_user_verify/1` execute dummy work across
  the full configured hasher set (`:hasher` and `:legacy_hashers`), and
  bundled adapters align weaker stored work factors (see `Digestif.Hasher`
  and `Digestif.Argon2id` `:dummy_costs` for exact guarantees and limits).

  Authentication libraries and applications with several independent
  hashing policies can use the explicit `{module, options}` API in
  `Digestif.Hasher` rather than global application configuration.

  ## Telemetry

  Digestif emits `:telemetry` span events for core operations:

    * `[:digestif, :hash, :start | :stop | :exception]` — emitted by
      `Digestif.hash/1` (direct calls to an adapter's `hash/2` are not
      instrumented). Metadata: `%{algorithm: String.t() | nil, telemetry_span_context: reference()}`.
    * `[:digestif, :verify, :start | :stop | :exception]` — emitted by
      `Digestif.verify?/2` and `Digestif.Hasher.verify_with_hashers/4`. Start
      metadata: `%{algorithm: String.t() | nil, legacy?: boolean(), telemetry_span_context: reference()}`;
      stop metadata adds `outcome: :ok | :error`.
    * `[:digestif, :no_user_verify, :start | :stop | :exception]` — emitted by
      `Digestif.no_user_verify/1` and `Digestif.Hasher.no_user_verify/3`.
      Metadata: `%{algorithm: String.t() | nil, telemetry_span_context: reference()}`
      (reporting the primary hasher's algorithm; duration covers all configured
      hashers run sequentially).

  `:exception` events include `kind` (`:error | :exit | :throw`), a redacted
  `reason` (exception module name, atom/tuple tag, or `:redacted` — never the
  exception message or matched payload), and a redacted `stacktrace` (argument
  lists replaced with arity). Passwords, stored hashes, salts, digests, and
  adapter options are never included in telemetry measurements or metadata.

  This redaction covers only the telemetry event itself: the re-raised
  exception and any crash report logged by the host still carry whatever the
  BEAM puts in them.
  """

  alias Digestif.{Argon2id, Hasher, Telemetry}

  @default_hasher {Argon2id, []}

  @doc """
  Hashes a value with the configured primary hasher.

  Work factors come from application configuration so hashing and
  verification share one resource budget. Raises `ArgumentError` if `value`
  exceeds `password_byte_limit/0`, so host applications should validate
  password length before calling `hash/1` (for example in a changeset) rather
  than surfacing a 500 error. Invalid configuration and backend failures also
  raise rather than returning an unusable hash.
  """
  @spec hash(String.t()) :: String.t()
  def hash(value) when is_binary(value) do
    {module, options} = hasher = primary_hasher()
    # password_byte_limit/1 also validates the hasher tuple and its options.
    limit = Hasher.password_byte_limit(hasher)
    Hasher.ensure_password_length!(value, limit)

    Telemetry.span_hash(module, fn ->
      case module.hash(value, options) do
        {:ok, encoded_hash} when is_binary(encoded_hash) ->
          encoded_hash

        _invalid ->
          raise "hasher #{inspect(module)} returned an invalid result from hash/2; " <>
                  "fix hash/2 to return {:ok, encoded_hash}"
      end
    end)
  end

  # Catch non-binary inputs inside a matched clause so BEAM raises a sanitized
  # ArgumentError rather than a FunctionClauseError carrying the raw argument.
  def hash(_value) do
    raise ArgumentError, "value must be a binary"
  end

  @doc """
  Returns whether a value matches a stored hash.

  Only the configured primary and legacy hashers are considered. Foreign,
  unknown, malformed, and over-budget hashes fail closed as `false`. On
  failure, runs dummy verification work for all other configured hashers so
  wrong-password failures match `no_user_verify/1`; successful matches return
  `true` immediately.
  """
  @spec verify?(String.t(), String.t()) :: boolean()
  def verify?(value, encoded_hash) when is_binary(value) and is_binary(encoded_hash) do
    match?(
      {:ok, _hasher},
      Hasher.verify_with_hashers(value, encoded_hash, primary_hasher(), legacy_hashers())
    )
  end

  # Avoid FunctionClauseError when a caller passes a nil or non-binary hash
  # (e.g. an OAuth-only user), which would otherwise log the plaintext password.
  def verify?(_value, _encoded_hash) do
    raise ArgumentError, "value and encoded_hash must be binaries"
  end

  @doc """
  Performs dummy verification work across the configured primary and legacy
  hashers and returns `false`.

  Call this when an account lookup finds no user or no stored password hash
  so missing-account and wrong-password paths perform comparable work,
  including while `:legacy_hashers` remain active.
  """
  @spec no_user_verify(String.t()) :: false
  def no_user_verify(value) when is_binary(value) do
    Hasher.no_user_verify(value, primary_hasher(), legacy_hashers())
  end

  def no_user_verify(_value) do
    raise ArgumentError, "value must be a binary"
  end

  @doc """
  Returns whether a stored hash should be replaced by the primary hasher.

  Call this after successful verification. Hashes belonging to an explicit
  legacy hasher always return `true`; primary hashes defer to that adapter's
  work-factor policy.
  """
  @spec needs_rehash?(String.t()) :: boolean()
  def needs_rehash?(encoded_hash) when is_binary(encoded_hash) do
    {primary, legacy_hashers} = configured_hashers()
    selected = Hasher.selected_hasher(encoded_hash, primary, legacy_hashers)
    Hasher.needs_rehash?(encoded_hash, selected, primary)
  end

  @doc """
  Returns the effective maximum password byte length accepted by the
  configured primary hasher.

  This is the smaller of the primary algorithm's own truncation limit (for
  example 72 bytes for `Digestif.Bcrypt`) and Digestif's defensive password
  ceiling.
  """
  @spec password_byte_limit() :: pos_integer()
  def password_byte_limit do
    Hasher.password_byte_limit(primary_hasher())
  end

  @doc """
  Validates the configured `:hasher` and `:legacy_hashers` application
  environment, returning `:ok` or `{:error, %ArgumentError{}}`.

  Call `:ok = Digestif.validate_config()` in the host application's
  `Application.start/2` so misconfigurations fail at startup rather than at
  the first login.
  """
  # ArgumentError is a stdlib struct that does not define ArgumentError.t(), so
  # naming %ArgumentError{} directly keeps the spec aligned with the contract
  # without introducing a project compile-time dependency.
  # credo:disable-for-next-line Credo.Check.Warning.SpecWithStruct
  @spec validate_config() :: :ok | {:error, %ArgumentError{}}
  def validate_config do
    configured_hashers()
    :ok
  rescue
    # Intentional rescue: convert the raising validate_set!/2 and
    # c:Digestif.Hasher.validate_options!/1 contract (ArgumentError) into a
    # tagged tuple, dropping the stacktrace because the error message fully
    # describes the invalid configuration.
    error in ArgumentError -> {:error, error}
  end

  defp configured_hashers do
    primary = primary_hasher()
    legacy = legacy_hashers()
    Hasher.validate_set!(primary, legacy)
    {primary, legacy}
  end

  defp primary_hasher do
    Application.get_env(:digestif, :hasher, @default_hasher)
  end

  defp legacy_hashers do
    Application.get_env(:digestif, :legacy_hashers, [])
  end
end
