defmodule Digestif.HasherTest do
  use ExUnit.Case, async: true

  alias Digestif.{Hasher, PBKDF2, TestHasher}

  defmodule MinimalPrimary do
    @behaviour Digestif.Hasher

    @impl true
    def hash(_value, _options), do: {:ok, "$minimal$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule MissingVerifyHasher do
    def hash(_value, _options), do: {:ok, "$broken$hash"}
    def no_user_verify(_value, _options), do: false
  end

  defmodule BadValidateOptionsHasher do
    @behaviour Digestif.Hasher

    @impl true
    def hash(_value, _options), do: {:ok, "$bad-validate$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false

    @impl true
    def validate_options!(_options), do: :error
  end

  defmodule InvalidAlgorithmHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "$invalid$"

    @impl true
    def hash(_value, _options), do: {:ok, "$invalid$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule NonBinaryAlgorithmHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: :not_a_binary

    @impl true
    def hash(_value, _options), do: {:ok, "$invalid$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule InvalidAliasesHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "bad-aliases"

    @impl true
    def algorithm_aliases, do: ["good", "$bad$"]

    @impl true
    def hash(_value, _options), do: {:ok, "$bad-aliases$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule DuplicateOwnAliasHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "dup-self"

    @impl true
    def algorithm_aliases, do: ["dup-self"]

    @impl true
    def hash(_value, _options), do: {:ok, "$dup-self$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule AliasOnlyPrimary do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm_aliases, do: ["pbkdf2-sha256"]

    @impl true
    def hash(_value, _options), do: {:ok, "$alias-only$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule InvalidByteLimitHasher do
    @behaviour Digestif.Hasher

    @impl true
    def password_byte_limit, do: 0

    @impl true
    def hash(_value, _options), do: {:ok, "$bad-limit$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule FaultyRehashHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "faulty-rehash"

    @impl true
    def hash(_value, _options), do: {:ok, "$faulty-rehash$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false

    @impl true
    def needs_rehash?(_encoded_hash, mode: :raise), do: raise("boom")
    def needs_rehash?(_encoded_hash, mode: :throw), do: throw(:boom)
    def needs_rehash?(_encoded_hash, mode: :non_boolean), do: :yes
  end

  describe "validate!/1" do
    test "rejects malformed tuples, non-keyword options, unloaded modules, and missing callbacks" do
      assert_raise ArgumentError, ~r/\{module, options\} tuple/, fn ->
        Hasher.validate!(:not_a_tuple)
      end

      assert_raise ArgumentError, ~r/keyword list/, fn ->
        Hasher.validate!({MinimalPrimary, [:not, :keyword]})
      end

      assert_raise ArgumentError, ~r/could not be loaded/, fn ->
        Hasher.validate!({Digestif.NoSuchHasherModule, []})
      end

      assert_raise ArgumentError, ~r/must implement verify\/3/, fn ->
        Hasher.validate!({MissingVerifyHasher, []})
      end

      assert_raise ArgumentError, ~r/validate_options!\/1 must return :ok/, fn ->
        Hasher.validate!({BadValidateOptionsHasher, []})
      end
    end

    test "rejects invalid algorithms, aliases, duplicates, and password byte limits" do
      assert_raise ArgumentError, ~r/invalid algorithm id/, fn ->
        Hasher.validate!({InvalidAlgorithmHasher, []})
      end

      assert_raise ArgumentError, ~r/invalid algorithm id/, fn ->
        Hasher.validate!({NonBinaryAlgorithmHasher, []})
      end

      assert_raise ArgumentError, ~r/invalid algorithm aliases/, fn ->
        Hasher.validate!({InvalidAliasesHasher, []})
      end

      assert_raise ArgumentError, ~r/must be unique/, fn ->
        Hasher.validate!({DuplicateOwnAliasHasher, []})
      end

      assert_raise ArgumentError, ~r/invalid password byte limit/, fn ->
        Hasher.validate!({InvalidByteLimitHasher, []})
      end
    end
  end

  describe "validate_set!/2" do
    test "rejects non-list legacy_hashers and legacy hashers omitting algorithm/0" do
      assert_raise ArgumentError, ~r/legacy_hashers must be a list/, fn ->
        Hasher.validate_set!({TestHasher, []}, :not_a_list)
      end

      assert_raise ArgumentError, ~r/must implement algorithm\/0/, fn ->
        Hasher.validate_set!({TestHasher, []}, [{MinimalPrimary, []}])
      end
    end

    test "rejects alias collisions even when primary omits algorithm/0" do
      assert_raise ArgumentError, ~r/must be unique/, fn ->
        Hasher.validate_set!({AliasOnlyPrimary, []}, [{PBKDF2, []}])
      end
    end
  end

  describe "needs_rehash?/3" do
    test "validates primary_hasher rather than swallowing invalid options as false" do
      assert_raise ArgumentError, ~r/iterations/, fn ->
        Hasher.needs_rehash?(
          "$pbkdf2-sha256$600000$aa$bb",
          {PBKDF2, [iterations: 1]},
          {PBKDF2, [iterations: 1]}
        )
      end
    end

    test "returns false when primary omits needs_rehash?/2 or when a custom predicate faults" do
      refute Hasher.needs_rehash?("$minimal$hash", {MinimalPrimary, []}, {MinimalPrimary, []})

      for mode <- [:raise, :throw, :non_boolean] do
        hasher = {FaultyRehashHasher, [mode: mode]}
        refute Hasher.needs_rehash?("$faulty-rehash$hash", hasher, hasher)
      end
    end
  end
end
