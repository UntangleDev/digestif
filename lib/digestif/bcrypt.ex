defmodule Digestif.Bcrypt do
  @moduledoc """
  Optional bcrypt password hashing backed by `bcrypt_elixir`, for migrating
  existing bcrypt user databases.

  Add `{:bcrypt_elixir, "~> 3.0"}` to the host application's dependencies
  before configuring this adapter. Bcrypt is an interoperability feature,
  not a recommendation: list this adapter under `:legacy_hashers`
  so existing `$2a$` and `$2b$` hashes — and PHP crypt_blowfish `$2y$`
  hashes, which verify by normalizing the prefix for the backend only —
  keep working and upgrade to the primary algorithm on the next successful
  login. Argon2id is the recommended primary algorithm; optional PBKDF2
  remains available for environments that specifically require it.

  `:log_rounds` (default `12`, floor `10`) is the cost used for new hashes
  and dummy work. When `verify/3` fails against a valid hash whose cost is
  below `:log_rounds`, it adds dummy Blowfish work at `cost..(:log_rounds - 1)`
  so total rounds equal `2^:log_rounds`. `:max_cost` defaults to the
  configured `:log_rounds` (ceiling `31`) and bounds the cost accepted from
  stored hashes before the backend is invoked, so a stored hash cannot request
  more work than a login this configuration already pays for; raise it
  explicitly only if a legacy database legitimately holds stronger hashes.
  Failed verifications of hashes stronger than `:log_rounds` (up to
  `:max_cost`) execute their stored cost without down-padding; when this
  adapter is listed under `:legacy_hashers` (where `hash/2` is never called),
  set `:log_rounds` equal to `:max_cost` to align the full legacy cost range.
  `:log_rounds` must not exceed `:max_cost` — such a configuration would mint
  hashes its own verifier rejects.

  ## Trust boundary

  Stored hashes are application-controlled database values, not untrusted
  network input. This adapter is a minimal resource preflight, defence in
  depth for corrupted, imported, or unexpectedly modified values: every
  bcrypt-family encoding is exactly 60 bytes, so the preflight checks that
  fixed length, validates the family prefix, cost (`04`..`31`), and 53-byte
  bcrypt Base64 body before `$2y$` normalization and the `:max_cost`
  decision, and hands valid-format hashes within budget to `bcrypt_elixir`.
  Values the preflight rejects fail closed after the configured dummy work so
  `bcrypt_elixir` never fast-rejects malformed inputs without running Blowfish.

  Bcrypt distinguishes only the first 72 bytes of a password and `bcrypt_elixir`
  uses C string length (`strlen`), which silently truncates at the first NUL
  byte (`<<0>>`). This adapter declares the 72-byte limit through
  `password_byte_limit/0` and rejects passwords exceeding 72 bytes or
  containing NUL bytes in `hash/2` rather than silently truncating new
  credentials.

  During `verify/3`, passwords exceeding the defensive ceiling owned by
  `Digestif.Hasher` fail closed through configured dummy work. For
  within-ceiling inputs:

  - `$2b$` and `$2y$` verifications slice the password to 72 bytes before
    calling `bcrypt_elixir` (preventing `:binary.bin_to_list/1` heap
    amplification while preserving compatibility with legacy hashes created
    from truncated inputs).
  - `$2a$` verifications refuse inputs of 255 bytes or more through dummy work
    rather than invoking `bcrypt_elixir`: this backend computes the `$2a$` key
    length as `(uint8_t)(strlen + 1)`, so inputs of 255 bytes or more wrap to
    zero and collapse the key to its first byte alone (8 bits of entropy).
  - Because only `hash/2` rejects NUL bytes, `verify/3` still stops at the
    first NUL byte when verifying legacy hashes (for example `"abc\0anything"`
    matches a legacy hash of `"abc"`).
  """

  @behaviour Digestif.Hasher

  alias Digestif.Hasher

  @algorithm "2b"
  @algorithm_aliases ["2a", "2y"]
  @backend Bcrypt

  # Every bcrypt-family encoding is exactly this long: prefix, two-digit
  # cost, and the 53-character bcrypt Base64 salt-plus-digest body.
  @encoded_length 60
  # Validate the full fixed 60-byte bcrypt grammar so malformed bodies and
  # out-of-range costs take the configured dummy path instead of fast-returning
  # from bcrypt_elixir's C NIF.
  @hash_pattern ~r"\A\$(2[aby])\$([0-9]{2})\$[./A-Za-z0-9]{53}\z"

  @minimum_cost 4
  @maximum_cost 31
  @password_byte_limit 72
  @legacy_2a_wrap_bytes 255

  @default_options [backend: @backend, log_rounds: 12, max_cost: nil]

  @impl true
  @spec algorithm() :: String.t()
  def algorithm, do: @algorithm

  @impl true
  @spec algorithm_aliases() :: [String.t()]
  def algorithm_aliases, do: @algorithm_aliases

  @doc "Returns the number of password bytes bcrypt distinguishes."
  @impl true
  @spec password_byte_limit() :: pos_integer()
  def password_byte_limit, do: @password_byte_limit

  @impl true
  @spec hash(String.t(), keyword()) :: {:ok, String.t()}
  def hash(password, options) when is_binary(password) and is_list(options) do
    normalized = normalize_options!(options)
    backend = backend!(normalized.backend)
    validate_hash_password!(password)

    encoded = backend.hash_pwd_salt(password, log_rounds: normalized.log_rounds)
    {:ok, ensure_bcrypt!(encoded)}
  end

  def hash(_password, _options) do
    raise ArgumentError, "password must be a binary and options must be a keyword list"
  end

  @impl true
  @spec verify(String.t(), String.t(), keyword()) :: boolean()
  def verify(password, encoded_hash, options)
      when is_binary(password) and is_binary(encoded_hash) and is_list(options) do
    normalized = normalize_options!(options)
    backend = backend!(normalized.backend)

    if byte_size(password) > Hasher.max_password_bytes() do
      dummy_verify(backend, normalized)
    else
      case parse_hash(encoded_hash) do
        # bcrypt_elixir computes the $2a$ key length as (uint8_t)(strlen + 1).
        # From 255 bytes the key collapses to the first byte, so the only hashes
        # such input can match carry eight bits of entropy. Refuse rather than verify.
        {:ok, %{prefix: "2a"}} when byte_size(password) >= @legacy_2a_wrap_bytes ->
          dummy_verify(backend, normalized)

        {:ok, %{cost: cost} = parsed} when cost <= normalized.max_cost ->
          bounded_password = bound_verify_password(password, parsed.prefix)
          verify_parsed(backend, bounded_password, parsed.backend_hash, cost, normalized)

        _malformed_or_out_of_bounds ->
          dummy_verify(backend, normalized)
      end
    end
  end

  def verify(_password, _encoded_hash, _options) do
    raise ArgumentError,
          "password and encoded_hash must be binaries and options must be a keyword list"
  end

  @impl true
  @spec no_user_verify(String.t(), keyword()) :: false
  def no_user_verify(password, options) when is_binary(password) and is_list(options) do
    normalized = normalize_options!(options)
    dummy_verify(backend!(normalized.backend), normalized)
  end

  def no_user_verify(_password, _options) do
    raise ArgumentError, "password must be a binary and options must be a keyword list"
  end

  @doc """
  Returns whether a stored bcrypt hash has a cost below `:log_rounds`, exceeds
  `:max_cost`, or uses a legacy prefix (`$2a$` or `$2y$`) at `:log_rounds`.

  Stronger hashes within `:max_cost` — including legacy `$2a$` and `$2y$`
  prefixes — return `false` rather than recommending a replacement that would
  downgrade their work factor to `:log_rounds`. To upgrade stronger legacy
  prefixes to `$2b$` without lowering cost, raise `:log_rounds` to match; to
  migrate off bcrypt altogether, configure `Digestif.Bcrypt` under
  `:legacy_hashers`.
  """
  @impl true
  @spec needs_rehash?(String.t(), keyword()) :: boolean()
  def needs_rehash?(encoded_hash, options \\ []) when is_binary(encoded_hash) do
    normalized = normalize_options!(options)

    case parse_hash(encoded_hash) do
      {:ok, parsed} ->
        # A format upgrade only replaces through hash/2 at normalized.log_rounds,
        # so skip legacy-prefix rehashing when the verified cost is already higher
        # (and still within :max_cost) rather than silently downgrading work factor.
        parsed.cost < normalized.log_rounds or
          parsed.cost > normalized.max_cost or
          (parsed.prefix != @algorithm and parsed.cost == normalized.log_rounds)

      :error ->
        true
    end
  end

  @doc false
  @impl true
  @spec validate_options!(keyword()) :: :ok
  def validate_options!(options) when is_list(options) do
    normalized = normalize_options!(options)
    backend!(normalized.backend)
    :ok
  end

  defp verify_parsed(backend, password, backend_hash, cost, normalized) do
    case call_verify_pass(backend, password, backend_hash) do
      {:ok, true} ->
        true

      {:ok, false} ->
        pad_failed_verify(backend, cost, normalized.log_rounds)
        false

      {:ok, other} ->
        other

      :error ->
        dummy_verify(backend, normalized)
    end
  end

  defp call_verify_pass(backend, password, backend_hash) do
    {:ok, backend.verify_pass(password, backend_hash)}
  rescue
    ArgumentError -> :error
  end

  # Each bcrypt cost step doubles Blowfish rounds, so running dummy work at
  # cost..(target - 1) adds (2^target - 2^cost) rounds and brings a failed
  # verification of a weaker hash up to 2^target rounds. Per-call setup
  # overhead remains, so timing is comparable rather than cycle-exact.
  defp pad_failed_verify(backend, cost, target) when cost < target do
    Enum.each(cost..(target - 1)//1, fn round ->
      backend.no_user_verify(log_rounds: round)
    end)
  end

  defp pad_failed_verify(_backend, _cost, _target), do: :ok

  defp dummy_verify(backend, normalized) do
    backend.no_user_verify(log_rounds: normalized.log_rounds)
  end

  defp backend!(backend) when is_atom(backend) do
    if Code.ensure_loaded?(backend) and
         function_exported?(backend, :hash_pwd_salt, 2) and
         function_exported?(backend, :verify_pass, 2) and
         function_exported?(backend, :no_user_verify, 1) do
      backend
    else
      raise ArgumentError,
            "Digestif.Bcrypt requires the optional :bcrypt_elixir " <>
              "dependency; add {:bcrypt_elixir, \"~> 3.0\"} to your deps"
    end
  end

  defp backend!(_backend), do: raise(ArgumentError, ":backend must be a module")

  defp normalize_options!(options) do
    options = Keyword.validate!(options, @default_options)
    backend = Keyword.fetch!(options, :backend)
    log_rounds = integer_option!(options, :log_rounds, 10, @maximum_cost)

    max_cost =
      case Keyword.fetch!(options, :max_cost) do
        nil -> log_rounds
        _configured -> integer_option!(options, :max_cost, @minimum_cost, @maximum_cost)
      end

    if log_rounds > max_cost do
      raise ArgumentError,
            "bcrypt :log_rounds must not exceed :max_cost; the configuration would " <>
              "mint hashes its own verification bound rejects"
    end

    %{backend: backend, log_rounds: log_rounds, max_cost: max_cost}
  end

  defp integer_option!(options, name, minimum, maximum) do
    value = Keyword.fetch!(options, name)

    if is_integer(value) and value >= minimum and value <= maximum do
      value
    else
      raise ArgumentError,
            "bcrypt :#{name} must be an integer between #{minimum} and #{maximum}"
    end
  end

  defp validate_hash_password!(password) do
    if byte_size(password) > @password_byte_limit do
      raise ArgumentError,
            "bcrypt passwords must not exceed #{@password_byte_limit} bytes"
    end

    if :binary.match(password, <<0>>) != :nomatch do
      raise ArgumentError, "bcrypt passwords must not contain NUL bytes"
    end
  end

  # Bound $2b$/$2y$ passwords before bcrypt_elixir converts them with
  # :binary.bin_to_list/1 so a large password cannot trigger 16x BEAM heap
  # amplification while preserving legacy verification for truncated hashes.
  # $2a$ inputs reaching this point are already below 255 bytes.
  defp bound_verify_password(password, prefix)
       when prefix in ["2b", "2y"] and byte_size(password) > @password_byte_limit,
       do: :binary.part(password, 0, @password_byte_limit)

  defp bound_verify_password(password, _prefix), do: password

  defp ensure_bcrypt!(<<"$2b$", _remainder::binary>> = encoded) do
    case parse_hash(encoded) do
      {:ok, _parsed} -> encoded
      :error -> raise ArgumentError, "bcrypt_elixir returned an unexpected hash format"
    end
  end

  defp ensure_bcrypt!(_unexpected) do
    raise ArgumentError, "bcrypt_elixir returned an unexpected hash format"
  end

  defp parse_hash(encoded_hash) when byte_size(encoded_hash) != @encoded_length, do: :error

  defp parse_hash(encoded_hash) do
    case Regex.run(@hash_pattern, encoded_hash, capture: :all_but_first) do
      [prefix, raw_cost] ->
        cost = String.to_integer(raw_cost)

        if cost >= @minimum_cost and cost <= @maximum_cost do
          {:ok,
           %{
             prefix: prefix,
             cost: cost,
             backend_hash: normalize_prefix(encoded_hash)
           }}
        else
          :error
        end

      nil ->
        :error
    end
  end

  # crypt_blowfish's $2y$ marks the same fixed algorithm bcrypt_elixir
  # implements as $2b$; the stored hash is never modified, only the copy
  # handed to the backend.
  defp normalize_prefix(<<"$2y$", remainder::binary>>), do: "$2b$" <> remainder
  defp normalize_prefix(encoded_hash), do: encoded_hash
end
