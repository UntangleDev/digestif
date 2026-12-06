defmodule DigestifTest do
  use ExUnit.Case, async: false

  alias Digestif.{Hasher, PBKDF2}
  alias Digestif.TestHasher

  defmodule NonBooleanVerifyHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "non-boolean"

    @impl true
    def hash(_value, _options), do: {:ok, "$non-boolean$hash"}

    @impl true
    def verify(_value, _encoded_hash, result: result), do: result

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule InvalidHashResultHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "invalid-hash"

    @impl true
    def hash(_value, result: result), do: result

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule NonFalseNoUserHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "non-false-no-user"

    @impl true
    def hash(_value, _options), do: {:ok, "$non-false-no-user$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, result: result), do: result
  end

  defmodule EightByteTruncatingHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "eight-byte"

    @impl true
    def password_byte_limit, do: 8

    @impl true
    def hash(value, _options), do: {:ok, "$eight-byte$" <> String.slice(value, 0, 8)}

    @impl true
    def verify(value, "$eight-byte$" <> stored, _options),
      do: String.slice(value, 0, 8) == stored

    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule RecordingLegacyHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "recording-legacy"

    @impl true
    def hash(value, _options), do: {:ok, "$recording-legacy$" <> value}

    @impl true
    def verify(value, "$recording-legacy$" <> stored, _options) do
      send(self(), {:facade_work, :legacy, :verify})
      value == stored
    end

    def verify(_value, _other, _options) do
      send(self(), {:facade_work, :legacy, :dummy})
      false
    end

    @impl true
    def no_user_verify(_value, _options) do
      send(self(), {:facade_work, :legacy, :no_user})
      false
    end
  end

  defmodule RecordingPrimaryHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "recording-primary"

    @impl true
    def hash(value, _options), do: {:ok, "$recording-primary$" <> value}

    @impl true
    def verify(value, "$recording-primary$" <> stored, _options) do
      send(self(), {:facade_work, :primary, :verify})
      value == stored
    end

    def verify(_value, _other, _options) do
      send(self(), {:facade_work, :primary, :dummy})
      false
    end

    @impl true
    def no_user_verify(_value, _options) do
      send(self(), {:facade_work, :primary, :no_user})
      false
    end
  end

  setup do
    original_hasher = Application.get_env(:digestif, :hasher)
    original_legacy = Application.get_env(:digestif, :legacy_hashers)

    on_exit(fn ->
      restore_env(:hasher, original_hasher)
      restore_env(:legacy_hashers, original_legacy)
    end)

    Application.delete_env(:digestif, :hasher)
    Application.delete_env(:digestif, :legacy_hashers)
    :ok
  end

  test "the facade hashes, verifies, and detects current hashes" do
    hash = Digestif.hash("correct horse battery staple")

    assert String.starts_with?(hash, "$argon2id$v=19$m=32768,t=2,p=1$")
    assert Digestif.verify?("correct horse battery staple", hash)
    refute Digestif.verify?("wrong password", hash)
    refute Digestif.no_user_verify("wrong password")
    refute Digestif.needs_rehash?(hash)
  end

  test "central configuration controls hashing and verification together" do
    Application.put_env(
      :digestif,
      :hasher,
      {PBKDF2, [iterations: 700_000, max_iterations: 700_000]}
    )

    hash = Digestif.hash("password")

    assert String.starts_with?(hash, "$pbkdf2-sha256$700000$")
    assert Digestif.verify?("password", hash)
    refute Digestif.needs_rehash?(hash)
  end

  test "verification admits only configured algorithms and marks legacy hashes" do
    Application.put_env(:digestif, :hasher, {TestHasher, []})
    Application.put_env(:digestif, :legacy_hashers, [{PBKDF2, []}])

    {:ok, legacy_hash} = PBKDF2.hash("password", [])
    {:ok, unknown_hash} = TestHasher.hash("password", [])
    unknown_hash = String.replace_prefix(unknown_hash, "$test-sha256$", "$unknown$")

    assert Digestif.verify?("password", legacy_hash)
    assert Digestif.needs_rehash?(legacy_hash)
    refute Digestif.verify?("password", unknown_hash)
  end

  test "non-boolean verification results raise instead of authenticating" do
    message =
      "hasher #{inspect(NonBooleanVerifyHasher)} returned a non-boolean result from verify/3; " <>
        "fix verify/3 to return true or false"

    for result <- [:error, {:error, :mismatch}] do
      hasher = {NonBooleanVerifyHasher, [result: result]}

      assert_raise RuntimeError, message, fn ->
        Hasher.verify_with_hashers("wrong password", "$non-boolean$hash", hasher, [])
      end

      Application.put_env(:digestif, :hasher, hasher)

      assert_raise RuntimeError, message, fn ->
        Digestif.verify?("wrong password", "$non-boolean$hash")
      end
    end
  end

  test "hasher sets reject algorithm collisions" do
    assert_raise ArgumentError, ~r/algorithm identifiers must be unique/, fn ->
      Hasher.validate_set!(
        {PBKDF2, []},
        [{PBKDF2, [iterations: 700_000, max_iterations: 700_000]}]
      )
    end
  end

  test "algorithm dispatch examines a bounded prefix" do
    enormous = "$" <> String.duplicate("a", 1_000_000)

    assert Hasher.selected_hasher(enormous, {TestHasher, []}, [{PBKDF2, []}]) ==
             {TestHasher, []}
  end

  test "invalid argument types raise ArgumentError without leaking passwords in stacktraces" do
    secret = "SUPER_SECRET_PLAINTEXT_PASSWORD"

    calls = [
      fn -> Digestif.hash(nil) end,
      fn -> Digestif.verify?(secret, nil) end,
      fn -> Digestif.verify?(secret, 123) end,
      fn -> Hasher.verify_with_hashers(secret, nil, {TestHasher, []}, []) end,
      fn -> Hasher.no_user_verify(secret, :invalid) end,
      fn -> Hasher.no_user_verify(secret, {TestHasher, []}, :invalid) end,
      fn -> Digestif.Argon2id.hash(secret, :invalid) end,
      fn -> Digestif.Argon2id.verify(secret, nil, []) end,
      fn -> Digestif.Argon2id.no_user_verify(secret, :invalid) end,
      fn -> Digestif.Bcrypt.hash(secret, :invalid) end,
      fn -> Digestif.Bcrypt.verify(secret, nil, []) end,
      fn -> Digestif.Bcrypt.no_user_verify(secret, :invalid) end,
      fn -> Digestif.PBKDF2.hash(secret, :invalid) end,
      fn -> Digestif.PBKDF2.verify(secret, nil, []) end,
      fn -> Digestif.PBKDF2.no_user_verify(secret, :invalid) end
    ]

    for call <- calls do
      try do
        call.()
        flunk("expected ArgumentError")
      rescue
        error in ArgumentError ->
          formatted = Exception.format(:error, error, __STACKTRACE__)
          refute String.contains?(formatted, secret)
      end
    end
  end

  test "invalid hash/2 results raise without inspecting the returned value" do
    secret = "LEAKED_SECRET_PAYLOAD"
    Application.put_env(:digestif, :hasher, {InvalidHashResultHasher, [result: {:error, secret}]})

    try do
      Digestif.hash("password")
      flunk("expected RuntimeError")
    rescue
      error in RuntimeError ->
        assert Exception.message(error) =~ "returned an invalid result from hash/2"
        refute String.contains?(Exception.message(error), secret)
    end
  end

  test "no_user_verify rejects non-false results and non-binary values" do
    message =
      "hasher #{inspect(NonFalseNoUserHasher)} returned a non-false result from no_user_verify/2; " <>
        "fix no_user_verify/2 to always return false"

    for result <- [true, nil, :ok, {:error, :nope}] do
      hasher = {NonFalseNoUserHasher, [result: result]}

      assert_raise RuntimeError, message, fn ->
        Hasher.no_user_verify("password", hasher)
      end

      Application.put_env(:digestif, :hasher, hasher)

      assert_raise RuntimeError, message, fn ->
        Digestif.no_user_verify("password")
      end
    end

    assert_raise ArgumentError, fn -> Digestif.no_user_verify(nil) end
    assert_raise ArgumentError, fn -> Hasher.no_user_verify(nil, {TestHasher, []}) end
    assert_raise ArgumentError, fn -> Digestif.Argon2id.no_user_verify(nil, []) end
    assert_raise ArgumentError, fn -> Digestif.Bcrypt.no_user_verify(nil, []) end
    assert Hasher.no_user_verify("password", {TestHasher, []}) == false
  end

  test "password_byte_limit/0 reports the effective cap enforced by hash/1" do
    ceiling = Hasher.max_password_bytes()
    assert Digestif.password_byte_limit() == ceiling

    Application.put_env(:digestif, :hasher, {TestHasher, []})
    assert Digestif.password_byte_limit() == ceiling

    at_limit = String.duplicate("a", ceiling)
    over_limit = at_limit <> "a"

    hash = Digestif.hash(at_limit)
    assert Digestif.verify?(at_limit, hash)
    refute Digestif.verify?(over_limit, hash)

    assert_raise ArgumentError, ~r/#{ceiling} bytes/, fn ->
      Digestif.hash(over_limit)
    end

    Application.put_env(:digestif, :hasher, {Digestif.Bcrypt, [log_rounds: 10]})
    assert Digestif.password_byte_limit() == 72

    # The facade must enforce the effective password_byte_limit/0 even when a
    # custom primary hasher declares a smaller limit and does not enforce it.
    Application.put_env(:digestif, :hasher, {EightByteTruncatingHasher, []})
    assert Digestif.password_byte_limit() == 8
    assert Digestif.hash("12345678") == "$eight-byte$12345678"

    assert_raise ArgumentError, ~r/8 bytes/, fn ->
      Digestif.hash("12345678-alice-long-secret")
    end
  end

  test "validate_config/0 validates the configured primary and legacy hashers" do
    assert :ok = Digestif.validate_config()

    Application.put_env(:digestif, :hasher, {PBKDF2, [iterations: 1]})
    assert {:error, %ArgumentError{message: message}} = Digestif.validate_config()
    assert message =~ "iterations"

    Application.put_env(:digestif, :hasher, {PBKDF2, []})
    Application.put_env(:digestif, :legacy_hashers, [{PBKDF2, []}])
    assert {:error, %ArgumentError{message: collision_message}} = Digestif.validate_config()
    assert collision_message =~ "must be unique"

    Application.put_env(:digestif, :hasher, {Digestif.Argon2id, [dummy_costs: [[m_cost: 16]]]})
    Application.delete_env(:digestif, :legacy_hashers)
    assert {:error, %ArgumentError{message: dummy_message}} = Digestif.validate_config()
    assert dummy_message =~ "dummy_costs"
  end

  test "documented bcrypt rehash flow preserves stronger in-budget legacy-prefix work factors" do
    password = "correct horse battery staple"
    Application.put_env(:digestif, :hasher, {Digestif.Bcrypt, [log_rounds: 10, max_cost: 11]})

    rehash_flow = fn stored ->
      if Digestif.verify?(password, stored) do
        if Digestif.needs_rehash?(stored),
          do: {:replaced, Digestif.hash(password)},
          else: {:kept, stored}
      else
        :rejected
      end
    end

    bcrypt_cost = fn hash ->
      [_, _, raw_cost, _] = String.split(hash, "$")
      String.to_integer(raw_cost)
    end

    strong_2a = Bcrypt.Base.hash_password(password, Bcrypt.Base.gen_salt(11, true))
    strong_2b = Bcrypt.Base.hash_password(password, Bcrypt.Base.gen_salt(11, false))
    strong_2y = String.replace_prefix(strong_2b, "$2b$", "$2y$")

    for stored <- [strong_2a, strong_2y] do
      assert {:kept, ^stored} = rehash_flow.(stored)
      assert bcrypt_cost.(stored) == 11
    end

    target_2a = Bcrypt.Base.hash_password(password, Bcrypt.Base.gen_salt(10, true))
    target_2b = Bcrypt.Base.hash_password(password, Bcrypt.Base.gen_salt(10, false))
    target_2y = String.replace_prefix(target_2b, "$2b$", "$2y$")

    for stored <- [target_2a, target_2y] do
      assert {:replaced, replacement} = rehash_flow.(stored)
      assert String.starts_with?(replacement, "$2b$10$")
      assert bcrypt_cost.(replacement) == 10
    end

    weak_2a = Bcrypt.Base.hash_password(password, Bcrypt.Base.gen_salt(9, true))
    weak_2b = Bcrypt.Base.hash_password(password, Bcrypt.Base.gen_salt(9, false))
    weak_2y = String.replace_prefix(weak_2b, "$2b$", "$2y$")

    for stored <- [weak_2a, weak_2y] do
      assert {:replaced, replacement} = rehash_flow.(stored)
      assert String.starts_with?(replacement, "$2b$10$")
      assert bcrypt_cost.(replacement) == 10
    end

    over_budget_2a = Bcrypt.Base.hash_password(password, Bcrypt.Base.gen_salt(12, true))
    assert :rejected = rehash_flow.(over_budget_2a)
    assert Digestif.needs_rehash?(over_budget_2a)

    # Listing Bcrypt under :legacy_hashers still migrates stronger legacy-prefix
    # hashes to the primary algorithm.
    Application.put_env(:digestif, :hasher, {TestHasher, []})

    Application.put_env(:digestif, :legacy_hashers, [
      {Digestif.Bcrypt, [log_rounds: 10, max_cost: 11]}
    ])

    for stored <- [strong_2a, strong_2y] do
      assert Digestif.verify?(password, stored)
      assert Digestif.needs_rehash?(stored)
    end
  end

  test "facade aligns failed-login work across primary and legacy hashers" do
    Application.put_env(:digestif, :hasher, {RecordingPrimaryHasher, []})
    Application.put_env(:digestif, :legacy_hashers, [{RecordingLegacyHasher, []}])

    drain = fn ->
      Stream.repeatedly(fn ->
        receive do
          {:facade_work, who, kind} -> {who, kind}
        after
          0 -> :done
        end
      end)
      |> Enum.take_while(&(&1 != :done))
    end

    refute Digestif.no_user_verify("wrong")
    assert drain.() == [{:primary, :no_user}, {:legacy, :no_user}]

    refute Digestif.verify?("wrong", "$recording-primary$secret")
    assert drain.() == [{:primary, :verify}, {:legacy, :no_user}]

    refute Digestif.verify?("wrong", "$recording-legacy$secret")
    assert drain.() == [{:legacy, :verify}, {:primary, :no_user}]

    refute Digestif.verify?("wrong", "$unknown$secret")
    assert drain.() == [{:primary, :dummy}, {:legacy, :no_user}]

    assert Digestif.verify?("secret", "$recording-legacy$secret")
    assert drain.() == [{:legacy, :verify}]
    assert Digestif.needs_rehash?("$recording-legacy$secret")
  end

  defp restore_env(key, nil), do: Application.delete_env(:digestif, key)
  defp restore_env(key, value), do: Application.put_env(:digestif, key, value)
end
