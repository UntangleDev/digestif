defmodule Digestif.Hasher do
  @moduledoc """
  Behaviour and migration dispatcher for password hashers.

  A hasher is configured as a `{module, options}` tuple. The module performs
  one algorithm; this dispatcher identifies the self-describing algorithm in
  a stored hash and routes verification only to the configured primary or
  legacy hashers.

  Hashers may expose a rehash predicate, configuration validation, aliases
  for compatible stored prefixes, and a password byte limit. The bundled
  adapters also perform a small resource preflight before invoking their
  cryptographic backend.

  Use the simpler `Digestif` facade in ordinary applications. This module is
  the extension and integration boundary for authentication libraries and
  custom hashers.

  ## Timing during legacy migration

  On failed verification (`verify_with_hashers/4` returning `:error`), the
  dispatcher runs `no_user_verify/2` sequentially for every *other* hasher in
  `[primary | legacy_hashers]`. Pair this with `no_user_verify/3` passing the
  exact same `legacy_hashers` list when an account lookup returns no stored
  hash (calling `no_user_verify/2` only runs the primary hasher's dummy work).
  Successful verifications return immediately without running extra dummy
  hashers, and `needs_rehash?/3` still flags legacy hashes for migration.

  Each bundled adapter also bounds and aligns within-algorithm work factors:

    * `Digestif.PBKDF2` derives the remaining `(:iterations - rounds)` dummy
      rounds on failed verification of weaker hashes.
    * `Digestif.Bcrypt` runs dummy Blowfish work at `cost..(:log_rounds - 1)`
      on failed verification of weaker hashes so total rounds match
      `2^:log_rounds`.
    * `Digestif.Argon2id` accepts `:dummy_costs` to execute an identical
      multiset of power-of-two cost profiles on both failure paths, and runs
      all configured dummy profiles on undeclared weaker hashes (or undeclared
      hashes with higher `:parallelism`) so they do not fast-fail.

  ### Guarantees and limits

  This aligns **cryptographic work**, bounded by the configured verification
  policy; it does not guarantee constant wall-clock response times. OS
  scheduling, BEAM dirty-CPU scheduler queuing, memory/cache effects, per-call
  setup overhead, database lookup differences, and network jitter remain
  outside Digestif's control. Stronger in-budget hashes above `:iterations`
  (PBKDF2), above `:log_rounds` (Bcrypt), or outside `:dummy_costs` (Argon2id)
  still execute more work than the primary dummy cost, and undeclared weaker
  Argon2id hashes (including non-power-of-two memory settings) execute their
  stored work *plus* the configured dummy profile(s). Custom hashers are
  responsible for aligning their own internal work-factor variance.

  Host applications must also return identical errors on unknown-user and
  wrong-password failures, avoid extra pre-response side effects on only one
  failure path, rate-limit login attempts for the combined failed-login CPU
  cost (dummy hashers run sequentially, so Argon2id peak native memory stays
  bounded by the largest single profile rather than the sum), and remove
  `:legacy_hashers` and `:dummy_costs` entries once migration completes.
  """

  alias Digestif.Telemetry

  @type t :: {module(), keyword()}

  # Defensive ceiling on password byte size enforced across the facade,
  # dispatcher, and bundled adapters to prevent memory/CPU amplification on
  # unbounded inputs while staying well above password-length standards.
  @max_password_bytes 4_096

  @doc """
  Hashes `value` under `options`, returning `{:ok, encoded_hash}`.

  The encoded hash must be self-describing: later verification routes on the
  algorithm identifier the hash carries, so what `hash/2` emits and what
  `c:algorithm/0` returns have to agree. Raise on invalid options rather than
  mint a hash the same configuration cannot verify.
  """
  @callback hash(value :: String.t(), options :: keyword()) :: {:ok, String.t()}

  @doc """
  Returns whether `value` matches `encoded_hash` under `options`.

  The dispatcher sends an unrecognised algorithm identifier to the *primary*
  hasher, so a primary implementation is handed foreign and malformed
  encodings and must fail closed as `false` — after work indistinguishable in
  time from a real comparison, never a fast structural reject that leaks, by
  latency, whether the hash was even one of its own. Compare digests with
  `:crypto.hash_equals/2`, not `==`.
  """
  @callback verify(value :: String.t(), encoded_hash :: String.t(), options :: keyword()) ::
              boolean()

  @doc """
  Does the same work as `c:verify/3` against a dummy hash, then returns `false`.

  This is the timing defence for a caller who names no stored hash — an
  unknown user. "No such account" and "wrong password" must take the same
  time, or the difference enumerates accounts. Returning anything truthy here
  would authenticate every such caller, so the return is `false`, always.
  """
  @callback no_user_verify(value :: String.t(), options :: keyword()) :: false

  @doc """
  Returns the self-describing algorithm identifier this hasher emits and
  dispatches on, e.g. `"argon2id"`.

  It must be the identifier segment of every hash `c:hash/2` mints, and it must
  be unique across a configured set — dispatch selects a hasher by this value,
  never by list order. A hasher listed under `:legacy_hashers` must implement
  it; a primary-only hasher that never needs to be distinguished from others
  may omit it and receive every unrecognised encoding.
  """
  @callback algorithm() :: String.t()

  @doc """
  Returns further stored identifiers this hasher also verifies, e.g. bcrypt's
  `"2a"` and `"2y"` for a `"2b"` hasher.

  Aliases share `c:algorithm/0`'s uniqueness rule: within one configured set,
  no two hashers may claim the same identifier or alias, so dispatch stays
  unambiguous.
  """
  @callback algorithm_aliases() :: [String.t()]

  @doc """
  Returns whether `encoded_hash` is weaker than `options` and should be
  replaced.

  Consulted only for the primary hasher, and only after a successful verify;
  a legacy hash always needs rehashing without asking. The dispatcher treats a
  raise or a non-boolean result as `false`, but that is a safety net, not a
  contract to lean on — decide deliberately.
  """
  @callback needs_rehash?(encoded_hash :: String.t(), options :: keyword()) :: boolean()

  @doc """
  Returns `:ok` for a valid `options` list, or raises `ArgumentError` to reject it.

  Runs before hashing or verification — and during application startup when
  the host validates its configuration — so a misconfiguration fails early
  rather than silently minting an unusable hash. This is the boundary check
  that lets `c:hash/2` and `c:verify/3` trust the options they are given.
  """
  @callback validate_options!(options :: keyword()) :: :ok

  @doc """
  Returns the number of leading password bytes this algorithm distinguishes.

  Implement it only for an algorithm that truncates — bcrypt at 72 bytes. A
  host that makes such a hasher primary should cap accepted passwords at
  `password_byte_limit/1` (or `Digestif.password_byte_limit/0`): bundled
  adapters such as `Digestif.Bcrypt` raise in `c:hash/2` rather than silently
  truncating, and a custom truncating adapter would otherwise verify distinct
  passwords sharing a prefix interchangeably. Omitting the callback declares
  no algorithm-specific truncation limit (the defensive ceiling still applies).
  """
  @callback password_byte_limit() :: pos_integer()

  @optional_callbacks algorithm: 0,
                      algorithm_aliases: 0,
                      needs_rehash?: 2,
                      validate_options!: 1,
                      password_byte_limit: 0

  @doc """
  Verifies a value against the hasher selected by the stored algorithm.

  Only the primary hasher and explicitly listed legacy hashers are eligible.
  Unknown or malformed algorithm identifiers fall back to the primary
  hasher, which must fail closed for foreign encodings. On failure, runs
  `c:no_user_verify/2` sequentially for every other hasher in
  `[primary | legacy_hashers]` so wrong-password failures perform the same
  cross-algorithm work as `no_user_verify/3`; successful verifications return
  immediately without extra dummy work. A hasher that violates the boolean
  return contract (or returns a non-`false` value from `c:no_user_verify/2`)
  raises rather than authenticating a truthy value.
  """
  @spec verify_with_hashers(String.t(), String.t(), t(), [t()]) :: {:ok, t()} | :error
  def verify_with_hashers(value, encoded_hash, primary, legacy_hashers)
      when is_binary(value) and is_binary(encoded_hash) do
    validate_set!(primary, legacy_hashers)
    {module, options} = selected = selected_hasher(encoded_hash, primary, legacy_hashers)
    legacy? = selected != primary
    other_hashers = Enum.reject([primary | legacy_hashers], &(&1 == selected))

    Telemetry.span_verify(module, legacy?, fn ->
      run_verify!(module, value, encoded_hash, options, other_hashers)
    end)
  end

  # Raise inside a matched clause so a non-binary stored hash never dumps the
  # plaintext password into a FunctionClauseError stacktrace.
  def verify_with_hashers(_value, _encoded_hash, _primary, _legacy_hashers) do
    raise ArgumentError, "value and encoded_hash must be binaries"
  end

  defp run_verify!(module, value, _encoded_hash, options, other_hashers)
       when byte_size(value) > @max_password_bytes do
    # Run dummy work directly inside this :verify span rather than calling
    # no_user_verify/3, so metrics record one :verify operation with
    # outcome: :error instead of nested spans.
    run_no_user_verify!(module, "", options)
    run_no_user_verifies!("", other_hashers)
    :error
  end

  defp run_verify!(module, value, encoded_hash, options, other_hashers) do
    case module.verify(value, encoded_hash, options) do
      true ->
        {:ok, {module, options}}

      false ->
        run_no_user_verifies!(value, other_hashers)
        :error

      _invalid ->
        raise "hasher #{inspect(module)} returned a non-boolean result from verify/3; " <>
                "fix verify/3 to return true or false"
    end
  end

  @doc """
  Runs dummy verification work sequentially for `primary` and any
  `legacy_hashers`, then returns `false`.

  Use this when an account lookup finds no stored hash (e.g., an unknown user
  or an account without a password) so missing-account and wrong-password
  responses perform comparable work. During a migration, pass the same
  `legacy_hashers` list given to `verify_with_hashers/4` so unknown-user work
  matches failed verification work. A hasher that returns anything other than
  literal `false` raises rather than authenticating the caller.
  """
  @spec no_user_verify(String.t(), t(), [t()]) :: false
  def no_user_verify(value, primary, legacy_hashers \\ [])

  def no_user_verify(value, {module, _options} = primary, legacy_hashers)
      when is_binary(value) and is_list(legacy_hashers) do
    validate_set!(primary, legacy_hashers)
    bounded = if byte_size(value) > @max_password_bytes, do: "", else: value

    Telemetry.span_no_user_verify(module, fn ->
      run_no_user_verifies!(bounded, [primary | legacy_hashers])
      false
    end)
  end

  def no_user_verify(_value, _primary, _legacy_hashers) do
    raise ArgumentError,
          "value must be a binary, primary must be a {module, options} tuple, " <>
            "and legacy_hashers must be a list of {module, options} tuples"
  end

  defp run_no_user_verifies!(value, hashers) do
    Enum.each(hashers, fn {module, options} ->
      run_no_user_verify!(module, value, options)
    end)
  end

  defp run_no_user_verify!(module, value, options) do
    case module.no_user_verify(value, options) do
      false ->
        false

      _invalid ->
        raise "hasher #{inspect(module)} returned a non-false result from no_user_verify/2; " <>
                "fix no_user_verify/2 to always return false"
    end
  end

  @doc """
  Returns whether a verified hash should be replaced by the primary hasher.

  A hash verified by a legacy hasher always needs rehashing. For the primary
  hasher, its optional `c:needs_rehash?/2` callback decides.
  """
  @spec needs_rehash?(String.t(), t(), t()) :: boolean()
  def needs_rehash?(encoded_hash, selected_hasher, primary_hasher) do
    validate!(primary_hasher)

    if selected_hasher != primary_hasher do
      true
    else
      {module, options} = primary_hasher

      if function_exported?(module, :needs_rehash?, 2) do
        safely_needs_rehash(module, encoded_hash, options)
      else
        false
      end
    end
  end

  @doc """
  Validates one hasher tuple and its options.
  """
  @spec validate!(t()) :: :ok
  def validate!({module, options}) when is_atom(module) and is_list(options) do
    unless Keyword.keyword?(options) do
      raise ArgumentError, "hasher options must be a keyword list"
    end

    unless Code.ensure_loaded?(module) do
      raise ArgumentError, "hasher #{inspect(module)} could not be loaded"
    end

    for {name, arity} <- [hash: 2, verify: 3, no_user_verify: 2] do
      unless function_exported?(module, name, arity) do
        raise ArgumentError, "hasher #{inspect(module)} must implement #{name}/#{arity}"
      end
    end

    if function_exported?(module, :validate_options!, 1) and
         module.validate_options!(options) != :ok do
      raise ArgumentError,
            "hasher #{inspect(module)} validate_options!/1 must return :ok"
    end

    algorithms = declared_algorithms({module, options})

    if length(algorithms) != length(Enum.uniq(algorithms)) do
      raise ArgumentError, "hasher algorithm identifiers must be unique"
    end

    validate_password_byte_limit!(module)
    :ok
  end

  def validate!(_hasher) do
    raise ArgumentError, "hasher must be a {module, options} tuple"
  end

  @doc """
  Validates a primary hasher and its legacy migration set.

  Legacy hashers must declare self-describing algorithm identifiers. All
  identifiers and aliases must be unique, so dispatch cannot depend on list
  order.
  """
  @spec validate_set!(t(), [t()]) :: :ok
  def validate_set!(primary, legacy_hashers) when is_list(legacy_hashers) do
    validate!(primary)

    Enum.each(legacy_hashers, fn hasher ->
      validate!(hasher)
      {module, _options} = hasher

      unless function_exported?(module, :algorithm, 0) and
               valid_algorithm?(module.algorithm()) do
        raise ArgumentError,
              "legacy hasher #{inspect(module)} must implement algorithm/0"
      end
    end)

    algorithms =
      Enum.flat_map(legacy_hashers, &declared_algorithms/1) ++
        declared_algorithms(primary)

    if length(algorithms) != length(Enum.uniq(algorithms)) do
      raise ArgumentError, "hasher algorithm identifiers must be unique"
    end

    :ok
  end

  def validate_set!(_primary, _legacy_hashers) do
    raise ArgumentError, "legacy_hashers must be a list of {module, options} tuples"
  end

  @doc """
  Returns the effective maximum password byte length accepted for `hasher`.

  This is the smaller of the hasher's `c:password_byte_limit/0` (for
  algorithms that truncate, such as bcrypt) and Digestif's defensive
  password ceiling.
  """
  @spec password_byte_limit(t()) :: pos_integer()
  def password_byte_limit({module, _options} = hasher) do
    validate!(hasher)

    if function_exported?(module, :password_byte_limit, 0),
      do: min(module.password_byte_limit(), @max_password_bytes),
      else: @max_password_bytes
  end

  @doc false
  @spec max_password_bytes() :: pos_integer()
  def max_password_bytes, do: @max_password_bytes

  @doc false
  @spec ensure_password_length!(binary(), pos_integer()) :: :ok
  def ensure_password_length!(password, limit \\ @max_password_bytes)
      when is_binary(password) and is_integer(limit) and limit > 0 do
    if byte_size(password) > limit do
      raise ArgumentError, "password must not exceed #{limit} bytes"
    end

    :ok
  end

  @doc false
  @spec selected_hasher(String.t(), t(), [t()]) :: t()
  def selected_hasher(encoded_hash, primary, legacy_hashers) do
    case encoded_algorithm(encoded_hash) do
      nil ->
        primary

      algorithm ->
        Enum.find([primary | legacy_hashers], primary, fn {module, _options} ->
          hasher_matches?(module, algorithm)
        end)
    end
  end

  defp hasher_matches?(module, algorithm) do
    (function_exported?(module, :algorithm, 0) and module.algorithm() == algorithm) or
      (function_exported?(module, :algorithm_aliases, 0) and
         algorithm in module.algorithm_aliases())
  end

  # Inspect at most the 64 bytes a valid identifier can occupy. This keeps
  # dispatch work bounded even when a caller supplies an enormous value.
  defp encoded_algorithm(<<"$", remainder::binary>>),
    do: take_algorithm(remainder, <<>>, 0)

  defp encoded_algorithm(_encoded_hash), do: nil

  defp take_algorithm(<<"$", _rest::binary>>, algorithm, size) when size > 0,
    do: algorithm

  defp take_algorithm(<<byte, rest::binary>>, algorithm, size) when size < 64,
    do: take_algorithm(rest, <<algorithm::binary, byte>>, size + 1)

  defp take_algorithm(_remainder, _algorithm, _size), do: nil

  defp declared_algorithms({module, _options}) do
    primary_id =
      if function_exported?(module, :algorithm, 0) do
        algorithm = module.algorithm()

        unless valid_algorithm?(algorithm) do
          raise ArgumentError, "hasher #{inspect(module)} returned an invalid algorithm id"
        end

        [algorithm]
      else
        []
      end

    primary_id ++ algorithm_aliases!(module)
  end

  defp algorithm_aliases!(module) do
    if function_exported?(module, :algorithm_aliases, 0) do
      aliases = module.algorithm_aliases()

      unless is_list(aliases) and Enum.all?(aliases, &valid_algorithm?/1) do
        raise ArgumentError, "hasher #{inspect(module)} returned invalid algorithm aliases"
      end

      aliases
    else
      []
    end
  end

  defp valid_algorithm?(algorithm) when is_binary(algorithm) do
    Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/, algorithm)
  end

  defp valid_algorithm?(_algorithm), do: false

  defp validate_password_byte_limit!(module) do
    if function_exported?(module, :password_byte_limit, 0) do
      limit = module.password_byte_limit()

      unless is_integer(limit) and limit > 0 do
        raise ArgumentError, "hasher #{inspect(module)} returned an invalid password byte limit"
      end
    end
  end

  # Intentional blanket rescue/catch: needs_rehash?/2 is an opportunistic
  # post-login upgrade check. Configuration errors are already rejected above
  # by validate!(primary_hasher), so a runtime fault inside a custom adapter's
  # predicate should skip rehashing rather than abort an authenticated login.
  defp safely_needs_rehash(module, encoded_hash, options) do
    module.needs_rehash?(encoded_hash, options) == true
  rescue
    _exception -> false
  catch
    _kind, _reason -> false
  end
end
