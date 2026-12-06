defmodule Digestif.BcryptTest do
  use ExUnit.Case, async: true

  alias Digestif.Bcrypt, as: BcryptHasher
  alias Digestif.{Hasher, PBKDF2}

  defmodule TwoASquatter do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "2a"

    @impl true
    def hash(password, options), do: PBKDF2.hash(password, options)

    @impl true
    def verify(password, encoded_hash, options),
      do: PBKDF2.verify(password, encoded_hash, options)

    @impl true
    def no_user_verify(password, options), do: PBKDF2.no_user_verify(password, options)
  end

  @password "correct horse battery staple"

  test "mints $2b$ hashes and validates options strictly" do
    assert {:ok, hash} = BcryptHasher.hash(@password, log_rounds: 10)
    assert String.starts_with?(hash, "$2b$10$")
    assert byte_size(hash) == 60

    assert BcryptHasher.verify(@password, hash, log_rounds: 10)
    refute BcryptHasher.verify("wrong password", hash, log_rounds: 10)
    refute BcryptHasher.no_user_verify(@password, log_rounds: 10)

    # OWASP floor for new hashes and dummy work; bcrypt's own cost ceiling.
    assert_raise ArgumentError, ~r/log_rounds/, fn ->
      BcryptHasher.validate_options!(log_rounds: 9)
    end

    assert_raise ArgumentError, ~r/log_rounds/, fn ->
      BcryptHasher.validate_options!(log_rounds: 32)
    end

    assert_raise ArgumentError, ~r/max_cost/, fn ->
      BcryptHasher.validate_options!(max_cost: 3)
    end

    # A cost that mints hashes the verification bound rejects is a
    # contradiction, not two independent settings.
    assert_raise ArgumentError, ~r/:log_rounds must not exceed :max_cost/, fn ->
      BcryptHasher.validate_options!(log_rounds: 12, max_cost: 10)
    end

    assert_raise ArgumentError, fn ->
      BcryptHasher.validate_options!(rounds: 12)
    end

    assert_raise ArgumentError, ~r/bcrypt_elixir/, fn ->
      BcryptHasher.validate_options!(backend: Digestif.NoSuchBcryptBackend)
    end

    assert_raise ArgumentError, ~r/:backend must be a module/, fn ->
      BcryptHasher.validate_options!(backend: "not-a-module")
    end

    assert :ok = BcryptHasher.validate_options!(log_rounds: 10)
  end

  test "verifies $2a$ and $2y$ prefixes and bounds the stored cost" do
    legacy_salt = Bcrypt.Base.gen_salt(10, true)
    legacy_hash = Bcrypt.Base.hash_password(@password, legacy_salt)
    assert String.starts_with?(legacy_hash, "$2a$10$")
    assert BcryptHasher.verify(@password, legacy_hash, log_rounds: 10)
    refute BcryptHasher.verify("wrong password", legacy_hash, log_rounds: 10)

    {:ok, modern_hash} = BcryptHasher.hash(@password, log_rounds: 10)
    php_hash = String.replace_prefix(modern_hash, "$2b$", "$2y$")
    assert BcryptHasher.verify(@password, php_hash, log_rounds: 10)
    refute BcryptHasher.verify("wrong password", php_hash, log_rounds: 10)

    # A stored cost above the default budget (:log_rounds) or an explicit
    # :max_cost fails closed without invoking the backend's variable-cost work.
    {:ok, strong_hash} = BcryptHasher.hash(@password, log_rounds: 11)
    refute BcryptHasher.verify(@password, strong_hash, log_rounds: 10)
    refute BcryptHasher.verify(@password, strong_hash, log_rounds: 10, max_cost: 10)
    assert BcryptHasher.verify(@password, strong_hash, log_rounds: 10, max_cost: 11)

    # Malformed encodings fail closed with the correct password.
    for bad <- [
          "",
          "$2b$10$short",
          String.replace_prefix(modern_hash, "$2b$", "$2z$"),
          String.replace_prefix(modern_hash, "$2b$10$", "$2b$aa$"),
          String.replace_prefix(modern_hash, "$2b$10$", "$2b$03$"),
          modern_hash <> "extra",
          String.slice(modern_hash, 0, 59) <> "!"
        ] do
      refute BcryptHasher.verify(@password, bad, log_rounds: 10)
    end
  end

  test "needs_rehash? tracks prefix and cost policy without downgrading stronger hashes" do
    {:ok, hash} = BcryptHasher.hash(@password, log_rounds: 10)
    {:ok, stronger} = BcryptHasher.hash(@password, log_rounds: 11)

    refute BcryptHasher.needs_rehash?(hash, log_rounds: 10)
    assert BcryptHasher.needs_rehash?(hash)
    assert BcryptHasher.needs_rehash?(hash, log_rounds: 11)
    refute BcryptHasher.needs_rehash?(stronger, log_rounds: 10, max_cost: 11)
    assert BcryptHasher.needs_rehash?(stronger, log_rounds: 10, max_cost: 10)
    assert BcryptHasher.needs_rehash?(String.replace_prefix(hash, "$2b$", "$2a$"), log_rounds: 10)
    assert BcryptHasher.needs_rehash?(String.replace_prefix(hash, "$2b$", "$2y$"), log_rounds: 10)
    assert BcryptHasher.needs_rehash?("not a hash", log_rounds: 10)

    # Stronger legacy prefixes within :max_cost must not trigger automatic
    # replacement at a lower :log_rounds target, which would downgrade cost.
    stronger_2a = Bcrypt.Base.hash_password(@password, Bcrypt.Base.gen_salt(11, true))
    stronger_2y = String.replace_prefix(stronger, "$2b$", "$2y$")

    for legacy_strong <- [stronger_2a, stronger_2y] do
      assert BcryptHasher.verify(@password, legacy_strong, log_rounds: 10, max_cost: 11)
      refute BcryptHasher.needs_rehash?(legacy_strong, log_rounds: 10, max_cost: 11)
      refute BcryptHasher.verify(@password, legacy_strong, log_rounds: 10, max_cost: 10)
      assert BcryptHasher.needs_rehash?(legacy_strong, log_rounds: 10, max_cost: 10)
    end

    # Legacy prefixes below :log_rounds continue to trigger upgrades.
    weaker_2a = Bcrypt.Base.hash_password(@password, Bcrypt.Base.gen_salt(9, true))
    weaker_2b = Bcrypt.Base.hash_password(@password, Bcrypt.Base.gen_salt(9, false))
    weaker_2y = String.replace_prefix(weaker_2b, "$2b$", "$2y$")

    for weaker <- [weaker_2a, weaker_2b, weaker_2y] do
      assert BcryptHasher.verify(@password, weaker, log_rounds: 10, max_cost: 11)
      assert BcryptHasher.needs_rehash?(weaker, log_rounds: 10, max_cost: 11)
    end
  end

  test "the dispatcher routes every bcrypt prefix through the declared aliases" do
    primary = {PBKDF2, []}
    legacy = {BcryptHasher, [log_rounds: 10]}

    {:ok, hash} = BcryptHasher.hash(@password, log_rounds: 10)

    for prefix <- ["$2b$", "$2a$", "$2y$"] do
      stored = String.replace_prefix(hash, "$2b$", prefix)

      assert {:ok, ^legacy} =
               Hasher.verify_with_hashers(@password, stored, primary, [legacy])

      assert Hasher.needs_rehash?(stored, legacy, primary)

      assert :error =
               Hasher.verify_with_hashers("wrong password", stored, primary, [legacy])
    end
  end

  test "bcrypt declares its 72-byte password limit" do
    assert BcryptHasher.password_byte_limit() == 72
    assert Hasher.password_byte_limit({BcryptHasher, [log_rounds: 10]}) == 72
  end

  test "bcrypt hash/2 rejects passwords over 72 bytes or containing NUL bytes" do
    exact_72 = String.duplicate("a", 72)
    assert {:ok, hash} = BcryptHasher.hash(exact_72, log_rounds: 10)
    assert BcryptHasher.verify(exact_72, hash, log_rounds: 10)

    # Legacy $2b$ verification slices >72-byte inputs (within the defensive
    # ceiling) before invoking bcrypt_elixir, preserving legacy compatibility.
    assert BcryptHasher.verify(exact_72 <> "extra", hash, log_rounds: 10)

    # Passwords exceeding the library-wide ceiling fail closed via dummy work.
    oversized = String.duplicate("a", Hasher.max_password_bytes() + 1)
    refute BcryptHasher.verify(oversized, hash, log_rounds: 10)

    assert_raise ArgumentError, ~r/72 bytes/, fn ->
      BcryptHasher.hash(exact_72 <> "x", log_rounds: 10)
    end

    assert_raise ArgumentError, ~r/NUL bytes/, fn ->
      BcryptHasher.hash("abc\0def", log_rounds: 10)
    end
  end

  test "bcrypt verify/3 bounds password length passed to the backend" do
    defmodule InspectingBcryptBackend do
      def hash_pwd_salt(_password, _options), do: raise("unused")

      def verify_pass(password, _encoded_hash) do
        send(self(), {:seen_password_bytes, byte_size(password)})
        false
      end

      def no_user_verify(_options) do
        send(self(), :seen_dummy_verify)
        false
      end
    end

    opts = [log_rounds: 10, backend: InspectingBcryptBackend]
    body = String.duplicate(".", 53)
    long_in_ceiling = String.duplicate("a", 500)

    refute BcryptHasher.verify(long_in_ceiling, "$2b$10$" <> body, opts)
    assert_received {:seen_password_bytes, 72}

    refute BcryptHasher.verify(long_in_ceiling, "$2y$10$" <> body, opts)
    assert_received {:seen_password_bytes, 72}

    # $2a$ inputs below 255 bytes reach the backend; 255+ bytes are refused via
    # dummy work rather than hitting bcrypt_elixir's (uint8_t)(strlen + 1) wrap.
    below_2a_wrap = String.duplicate("a", 254)
    refute BcryptHasher.verify(below_2a_wrap, "$2a$10$" <> body, opts)
    assert_received {:seen_password_bytes, 254}

    for wrapped <- [String.duplicate("a", 255), long_in_ceiling] do
      refute BcryptHasher.verify(wrapped, "$2a$10$" <> body, opts)
      assert_received :seen_dummy_verify
      refute_received {:seen_password_bytes, _}
    end

    over_ceiling = String.duplicate("a", Hasher.max_password_bytes() + 1)
    refute BcryptHasher.verify(over_ceiling, "$2b$10$" <> body, opts)
    assert_received :seen_dummy_verify
    refute_received {:seen_password_bytes, _}
  end

  test "bcrypt verify/3 refuses >=255-byte inputs against degenerate $2a$ hashes" do
    salt = Bcrypt.Base.gensalt_nif(:crypto.strong_rand_bytes(16), 10, ?a)
    stored = Bcrypt.Base.hash_password(String.duplicate("a", 255), salt)

    # Confirm the underlying backend collapses >=255-byte $2a$ inputs to key[0],
    # and verify Digestif refuses them via dummy work instead of matching.
    assert Bcrypt.verify_pass("a" <> String.duplicate("Q", 900), stored)
    refute BcryptHasher.verify("a" <> String.duplicate("Q", 900), stored, log_rounds: 10)
    refute BcryptHasher.verify(String.duplicate("a", 255), stored, log_rounds: 10)
  end

  test "configuration rejects alias collisions between hashers" do
    assert_raise ArgumentError, ~r/must be unique/, fn ->
      Hasher.validate_set!(
        {PBKDF2, []},
        [
          {BcryptHasher, [log_rounds: 10]},
          {TwoASquatter, []}
        ]
      )
    end
  end

  defmodule BrokenBcryptBackend do
    def hash_pwd_salt(_password, _options), do: Process.get(:broken_bcrypt_output)

    def verify_pass(_password, _hash) do
      raise ArgumentError, "malformed backend input"
    end

    def no_user_verify(_options) do
      send(self(), :broken_bcrypt_dummy)
      false
    end
  end

  test "hash/2 rejects unexpected backend encodings" do
    opts = [log_rounds: 10, backend: BrokenBcryptBackend]

    for unexpected <- ["$2b$10$too-short", "$2a$10$" <> String.duplicate(".", 53)] do
      Process.put(:broken_bcrypt_output, unexpected)

      assert_raise ArgumentError, ~r/unexpected hash format/, fn ->
        BcryptHasher.hash(@password, opts)
      end
    end
  end

  test "verify/3 falls back to dummy work on backend ArgumentError" do
    opts = [log_rounds: 10, backend: BrokenBcryptBackend]
    valid_shape = "$2b$08$" <> String.duplicate(".", 53)

    refute BcryptHasher.verify(@password, valid_shape, opts)
    assert_received :broken_bcrypt_dummy
    refute_received :broken_bcrypt_dummy
  end

  defmodule CostTrackingBcryptBackend do
    def hash_pwd_salt(_password, _options), do: raise("unused")

    def verify_pass(password, encoded_hash) do
      [_, _, cost, _] = String.split(encoded_hash, "$")
      send(self(), {:bcrypt_work, :verify, String.to_integer(cost)})

      case Process.get(:cost_tracking_bcrypt_result) do
        nil -> password == "match"
        result -> result
      end
    end

    def no_user_verify(log_rounds: rounds) do
      send(self(), {:bcrypt_work, :dummy, rounds})
      false
    end
  end

  test "verify/3 pads failed verifications of weaker hashes to 2^:log_rounds rounds" do
    opts = [log_rounds: 10, max_cost: 11, backend: CostTrackingBcryptBackend]
    body = String.duplicate(".", 53)

    total_rounds = fn ->
      Stream.repeatedly(fn ->
        receive do
          {:bcrypt_work, _kind, cost} -> Bitwise.bsl(1, cost)
        after
          0 -> :done
        end
      end)
      |> Enum.take_while(&(&1 != :done))
      |> Enum.sum()
    end

    refute BcryptHasher.no_user_verify("wrong", opts)
    assert total_rounds.() == Bitwise.bsl(1, 10)

    for hash <- ["$2b$04$" <> body, "$2a$08$" <> body, "$2y$09$" <> body, "$2b$10$" <> body] do
      refute BcryptHasher.verify("wrong", hash, opts)
      assert total_rounds.() == Bitwise.bsl(1, 10)
    end

    # Successful verification of a weaker hash skips padding.
    assert BcryptHasher.verify("match", "$2b$08$" <> body, opts)
    assert_received {:bcrypt_work, :verify, 8}
    refute_received {:bcrypt_work, :dummy, _}

    # Stronger in-budget hash performs its stored cost without extra dummy work.
    refute BcryptHasher.verify("wrong", "$2b$11$" <> body, opts)
    assert_received {:bcrypt_work, :verify, 11}
    refute_received {:bcrypt_work, :dummy, _}

    # Non-boolean backend results pass through so Hasher can enforce its contract.
    Process.put(:cost_tracking_bcrypt_result, :unexpected)
    assert BcryptHasher.verify("wrong", "$2b$08$" <> body, opts) == :unexpected
    assert_received {:bcrypt_work, :verify, 8}
    refute_received {:bcrypt_work, :dummy, _}
  end
end
