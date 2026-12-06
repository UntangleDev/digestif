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

  defmodule LargeLimitHasher do
    @behaviour Digestif.Hasher

    @impl true
    def password_byte_limit, do: 10_000

    @impl true
    def hash(_value, _options), do: {:ok, "$large-limit$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(value, _options) do
      send(self(), {:large_limit_no_user, byte_size(value)})
      false
    end
  end

  defmodule TrackingLegacyHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "tracking-legacy"

    @impl true
    def hash(_value, _options), do: {:ok, "$tracking-legacy$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(value, _options) do
      send(self(), {:tracking_legacy_no_user, byte_size(value)})
      false
    end
  end

  defmodule RecordingAlphaHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "alpha"

    @impl true
    def hash(value, _options), do: {:ok, "$alpha$" <> value}

    @impl true
    def verify(value, "$alpha$" <> stored, _options) do
      send(self(), {:work, :alpha, :verify, value})
      value == stored
    end

    def verify(value, _other, _options) do
      send(self(), {:work, :alpha, :dummy_via_verify, value})
      false
    end

    @impl true
    def no_user_verify(value, _options) do
      send(self(), {:work, :alpha, :no_user, value})
      false
    end
  end

  defmodule RecordingBetaHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "beta"

    @impl true
    def hash(value, _options), do: {:ok, "$beta$" <> value}

    @impl true
    def verify(value, "$beta$" <> stored, _options) do
      send(self(), {:work, :beta, :verify, value})
      value == stored
    end

    def verify(value, _other, _options) do
      send(self(), {:work, :beta, :dummy_via_verify, value})
      false
    end

    @impl true
    def no_user_verify(value, _options) do
      send(self(), {:work, :beta, :no_user, value})
      false
    end
  end

  defmodule RecordingGammaHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "gamma"

    @impl true
    def hash(value, _options), do: {:ok, "$gamma$" <> value}

    @impl true
    def verify(value, "$gamma$" <> stored, _options) do
      send(self(), {:work, :gamma, :verify, value})
      value == stored
    end

    def verify(value, _other, _options) do
      send(self(), {:work, :gamma, :dummy_via_verify, value})
      false
    end

    @impl true
    def no_user_verify(value, options) do
      send(self(), {:work, :gamma, :no_user, value})
      Keyword.get(options, :no_user_result, false)
    end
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

  describe "password byte bounds" do
    test "password_byte_limit/1 caps declared limits at the defensive ceiling" do
      ceiling = Hasher.max_password_bytes()

      assert Hasher.password_byte_limit({TestHasher, []}) == ceiling
      assert Hasher.password_byte_limit({LargeLimitHasher, []}) == ceiling
      assert Hasher.password_byte_limit({Digestif.Bcrypt, [log_rounds: 10]}) == 72
    end

    test "verify_with_hashers/4 and no_user_verify/2 bound oversized passwords via dummy work" do
      oversized = String.duplicate("a", Hasher.max_password_bytes() + 1)

      assert :error =
               Hasher.verify_with_hashers(
                 oversized,
                 "$large-limit$hash",
                 {LargeLimitHasher, []},
                 []
               )

      assert_received {:large_limit_no_user, 0}

      assert false == Hasher.no_user_verify(oversized, {LargeLimitHasher, []})
      assert_received {:large_limit_no_user, 0}

      # Oversized passwords against a legacy hash must execute bounded dummy work
      # across both the selected legacy hasher and the primary hasher, matching
      # no_user_verify/3 with the same legacy list.
      assert :error =
               Hasher.verify_with_hashers(
                 oversized,
                 "$tracking-legacy$hash",
                 {LargeLimitHasher, []},
                 [{TrackingLegacyHasher, []}]
               )

      assert_received {:tracking_legacy_no_user, 0}
      assert_received {:large_limit_no_user, 0}

      assert false ==
               Hasher.no_user_verify(
                 oversized,
                 {LargeLimitHasher, []},
                 [{TrackingLegacyHasher, []}]
               )

      assert_received {:large_limit_no_user, 0}
      assert_received {:tracking_legacy_no_user, 0}
    end
  end

  describe "migration failure-work alignment" do
    test "unknown-user and wrong-password failures run every configured hasher once" do
      primary = {RecordingAlphaHasher, []}
      legacy = [{RecordingBetaHasher, []}, {RecordingGammaHasher, []}]
      expected_hashers = [:alpha, :beta, :gamma]

      drain_work = fn ->
        Stream.repeatedly(fn ->
          receive do
            {:work, name, kind, value} -> {name, kind, value}
          after
            0 -> :done
          end
        end)
        |> Enum.take_while(&(&1 != :done))
      end

      assert false == Hasher.no_user_verify("wrong", primary, legacy)
      no_user = drain_work.()

      assert no_user == [
               {:alpha, :no_user, "wrong"},
               {:beta, :no_user, "wrong"},
               {:gamma, :no_user, "wrong"}
             ]

      for {stored, expected_selected, expected_kind} <- [
            {"$alpha$secret", :alpha, :verify},
            {"$beta$secret", :beta, :verify},
            {"$gamma$secret", :gamma, :verify},
            {"$foreign$secret", :alpha, :dummy_via_verify}
          ] do
        assert :error = Hasher.verify_with_hashers("wrong", stored, primary, legacy)
        work = drain_work.()
        assert Enum.sort(Enum.map(work, &elem(&1, 0))) == expected_hashers
        assert {expected_selected, expected_kind, "wrong"} in work
        assert Enum.count(work, &match?({_, :no_user, "wrong"}, &1)) == 2
      end

      # Successful legacy verification returns immediately without dummy padding
      # and still marks the hash for migration.
      assert {:ok, {RecordingBetaHasher, []}} =
               Hasher.verify_with_hashers("secret", "$beta$secret", primary, legacy)

      assert drain_work.() == [{:beta, :verify, "secret"}]
      assert Hasher.needs_rehash?("$beta$secret", {RecordingBetaHasher, []}, primary)
    end

    test "non-false legacy no_user_verify/2 results raise on both failure paths" do
      primary = {RecordingAlphaHasher, []}
      broken_legacy = [{RecordingGammaHasher, [no_user_result: true]}]

      assert_raise RuntimeError, ~r/non-false result from no_user_verify\/2/, fn ->
        Hasher.no_user_verify("wrong", primary, broken_legacy)
      end

      assert_raise RuntimeError, ~r/non-false result from no_user_verify\/2/, fn ->
        Hasher.verify_with_hashers("wrong", "$alpha$secret", primary, broken_legacy)
      end
    end
  end
end
