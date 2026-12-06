defmodule Digestif.RecordingArgon2Backend do
  @moduledoc """
  Fake Argon2 backend that records every call without doing native work,
  proving which stored hashes reach the real verification path.
  """

  def hash_pwd_salt(_password, _options) do
    notify(:hash_pwd_salt)
    raise "the recording backend never mints hashes"
  end

  def verify_pass(_password, phc_hash) do
    notify({:verify_pass, phc_hash})
    false
  end

  def no_user_verify(_options) do
    notify(:no_user_verify)
    false
  end

  defp notify(message) do
    case Process.whereis(:argon2_backend_probe) do
      nil -> :ok
      pid -> send(pid, {:argon2_backend, message})
    end
  end
end

defmodule Digestif.Argon2idTest do
  use ExUnit.Case, async: false

  alias Digestif.Argon2id

  # The validator enforces the OWASP floor, so tests run the real algorithm
  # at the floor itself; tests should not weaken production parameters.
  @test_options [t_cost: 2, m_cost: 15, parallelism: 1]

  test "secure defaults produce a standard PHC Argon2id hash" do
    assert Argon2id.algorithm() == "argon2id"
    assert {:ok, encoded} = Argon2id.hash("correct horse battery staple", [])

    assert encoded =~ ~r/\A\$argon2id\$v=19\$m=32768,t=2,p=1\$/
    assert Argon2id.verify("correct horse battery staple", encoded, [])
    refute Argon2id.verify("wrong password", encoded, [])
    refute Argon2id.needs_rehash?(encoded)
    refute Argon2id.needs_rehash?(encoded, [])
  end

  test "malformed and foreign hashes fail closed with dummy work" do
    assert {:ok, encoded} = Argon2id.hash("correct horse battery staple", @test_options)
    branded_envelope = String.replace_prefix(encoded, "$argon2id$", "$foreign$argon2id$")

    refute Argon2id.verify("correct horse battery staple", branded_envelope, @test_options)
    refute Argon2id.verify("correct horse battery staple", "not-a-hash", @test_options)

    malformed = String.replace(encoded, "m=32768,t=2,p=1", "m=1,t=0,p=0")
    refute Argon2id.verify("correct horse battery staple", malformed, @test_options)

    nif_invalid = String.replace(encoded, "m=32768,t=2,p=1", "m=1,t=1,p=1")
    refute Argon2id.verify("correct horse battery staple", nif_invalid, @test_options)
    refute Argon2id.no_user_verify("arbitrary password", @test_options)
  end

  test "stored parameters beyond the verification budget fail closed" do
    password = "correct horse battery staple"
    assert {:ok, encoded} = Argon2id.hash(password, @test_options)
    ["", "argon2id", version, _parameters, salt, hash] = String.split(encoded, "$")

    rebuild = fn parameters, salt_part, hash_part ->
      Enum.join(["", "argon2id", version, parameters, salt_part, hash_part], "$")
    end

    # The budget defaults to the configured costs, so a stored hash may not
    # request even one step more memory, passes, or lanes than a login this
    # configuration already pays for.
    for hostile <- [
          rebuild.("m=65536,t=2,p=1", salt, hash),
          rebuild.("m=32768,t=3,p=1", salt, hash),
          rebuild.("m=32768,t=2,p=2", salt, hash)
        ] do
      refute Argon2id.verify(password, hostile, @test_options)
      assert Argon2id.needs_rehash?(hostile, @test_options)
    end

    # An explicit budget re-admits stronger imported hashes up to exactly
    # its dimensions and not past them.
    budgeted = @test_options ++ [verification_budget: [m_cost: 16, t_cost: 3]]
    within = rebuild.("m=65536,t=3,p=1", salt, hash)
    refute Argon2id.needs_rehash?(within, budgeted)
    assert Argon2id.needs_rehash?(rebuild.("m=131072,t=3,p=1", salt, hash), budgeted)
    assert Argon2id.needs_rehash?(rebuild.("m=65536,t=4,p=1", salt, hash), budgeted)

    # A genuine hash minted at stronger costs verifies only under a budget
    # that admits it.
    stronger_options = [t_cost: 2, m_cost: 16, parallelism: 1]
    assert {:ok, stronger} = Argon2id.hash(password, stronger_options)
    refute Argon2id.verify(password, stronger, @test_options)
    assert Argon2id.verify(password, stronger, budgeted)
  end

  test "hostile stored values never reach the native verification path" do
    Process.register(self(), :argon2_backend_probe)

    on_exit(fn ->
      Process.whereis(:argon2_backend_probe) && Process.unregister(:argon2_backend_probe)
    end)

    options = Keyword.put(@test_options, :backend, Digestif.RecordingArgon2Backend)
    salt = Base.encode64(:binary.copy(<<1>>, 16), padding: false)
    hash = Base.encode64(:binary.copy(<<2>>, 32), padding: false)

    rebuild = fn parameters, salt_part, hash_part ->
      Enum.join(["", "argon2id", "v=19", parameters, salt_part, hash_part], "$")
    end

    # Positive control: an in-budget stored hash does reach verify_pass, so
    # the probe genuinely observes the native path.
    in_budget = rebuild.("m=32768,t=2,p=1", salt, hash)
    refute Argon2id.verify("password", in_budget, options)
    assert_received {:argon2_backend, {:verify_pass, ^in_budget}}

    # An explicitly budgeted stronger hash reaches the backend too — but
    # only under the budget that admits it.
    stronger = rebuild.("m=65536,t=2,p=1", salt, hash)
    budgeted = Keyword.put(options, :verification_budget, m_cost: 16)
    refute Argon2id.verify("password", stronger, budgeted)
    assert_received {:argon2_backend, {:verify_pass, ^stronger}}

    # One byte past the total encoded ceiling: the labels, parameters, and
    # salt come to 54 bytes, so a 267-character tag segment lands the whole
    # value on 321 bytes, rejected before any decoding.
    over_length = rebuild.("m=32768,t=2,p=1", salt, String.duplicate("A", 267))
    assert byte_size(over_length) == 321

    hostile = [
      # The exact historical failure shape: the old encoding-level maxima
      # requesting 4 GiB with maximal time and lane costs.
      rebuild.("m=4194304,t=16,p=16", salt, hash),
      # One step past each default-budget dimension (the configured costs).
      rebuild.("m=65536,t=2,p=1", salt, hash),
      rebuild.("m=32768,t=3,p=1", salt, hash),
      rebuild.("m=32768,t=2,p=2", salt, hash),
      over_length
    ]

    for stored <- hostile do
      refute Argon2id.verify("password", stored, options)

      # Rejected values pay exactly the bounded dummy verification and are
      # never handed to the backend's real verification entry point.
      assert_received {:argon2_backend, :no_user_verify}
      refute_received {:argon2_backend, {:verify_pass, _phc}}
    end
  end

  test "rehash detection compares memory, time, lanes, and version" do
    stored_options = [t_cost: 2, m_cost: 16, parallelism: 1]
    assert {:ok, encoded} = Argon2id.hash("correct horse battery staple", stored_options)

    refute Argon2id.needs_rehash?(encoded, stored_options)

    # Under a weaker configuration the stored hash exceeds the default
    # verification budget, so it reports true from the budget side.
    assert Argon2id.needs_rehash?(encoded, t_cost: 2, m_cost: 15, parallelism: 1)

    # A budget that admits it restores the directional comparison: the
    # stored hash is stronger, so no rehash is needed.
    refute Argon2id.needs_rehash?(encoded,
             t_cost: 2,
             m_cost: 15,
             parallelism: 1,
             verification_budget: [m_cost: 16]
           )

    assert Argon2id.needs_rehash?(encoded, Keyword.put(stored_options, :m_cost, 17))
    assert Argon2id.needs_rehash?(encoded, Keyword.put(stored_options, :t_cost, 3))
    assert Argon2id.needs_rehash?(encoded, Keyword.put(stored_options, :parallelism, 2))
    assert Argon2id.needs_rehash?(String.replace(encoded, "v=19", "v=16"), stored_options)
    assert Argon2id.needs_rehash?("malformed", stored_options)

    # Weak imported salt (< 16 bytes) or short tag (< 32 bytes) must be flagged
    # for rehash even when m/t/p match the configured costs.
    short_salt =
      Argon2.Base.hash_password(
        "correct horse battery staple",
        :crypto.strong_rand_bytes(8),
        m_cost: 15,
        t_cost: 2,
        parallelism: 1,
        hashlen: 32
      )

    short_tag =
      Argon2.Base.hash_password(
        "correct horse battery staple",
        :crypto.strong_rand_bytes(16),
        m_cost: 15,
        t_cost: 2,
        parallelism: 1,
        hashlen: 4
      )

    assert Argon2id.verify("correct horse battery staple", short_salt, @test_options)
    assert Argon2id.needs_rehash?(short_salt, @test_options)
    assert Argon2id.verify("correct horse battery staple", short_tag, @test_options)
    assert Argon2id.needs_rehash?(short_tag, @test_options)
  end

  test "adapter options are validated before the hasher is configured" do
    assert :ok = Argon2id.validate_options!([])
    assert :ok = Argon2id.validate_options!(@test_options)

    for {options, message} <- [
          {[unknown: true], ~r/unknown keys \[:unknown\]/},
          # Salt and tag sizes are fixed conventions, no longer options.
          {[salt_len: 16], ~r/unknown keys \[:salt_len\]/},
          {[hashlen: 32], ~r/unknown keys \[:hashlen\]/},
          {[t_cost: 0], ~r/:t_cost/},
          {[t_cost: 1], ~r/:t_cost/},
          {[t_cost: 17], ~r/:t_cost/},
          {[m_cost: 14], ~r/:m_cost/},
          {[m_cost: 2], ~r/:m_cost/},
          {[m_cost: 22], ~r/:m_cost/},
          {[parallelism: 0], ~r/:parallelism/},
          {[parallelism: 9], ~r/:parallelism/},
          # Budget dimensions may neither undercut the configured costs nor
          # exceed the absolute option bounds.
          {[verification_budget: [unknown: 1]], ~r/unknown keys \[:unknown\]/},
          {[m_cost: 16, verification_budget: [m_cost: 15]], ~r/verification_budget m_cost/},
          {[verification_budget: [m_cost: 22]], ~r/verification_budget m_cost/},
          {[verification_budget: [t_cost: 17]], ~r/verification_budget t_cost/},
          {[verification_budget: [parallelism: 9]], ~r/verification_budget parallelism/},
          # :dummy_costs must be distinct keyword lists bounded by :verification_budget
          # and libargon2's minimum parameter floors.
          {[dummy_costs: :invalid], ~r/:dummy_costs must be a list/},
          {[dummy_costs: [:invalid]], ~r/each Argon2id :dummy_costs entry/},
          {[dummy_costs: [[:not_kw]]], ~r/each Argon2id :dummy_costs entry/},
          {[dummy_costs: [[unknown: 1]]], ~r/unknown keys \[:unknown\]/},
          {[dummy_costs: [[]]], ~r/distinct and differ from the configured cost/},
          {[dummy_costs: [[m_cost: 15, t_cost: 2, parallelism: 1]]], ~r/distinct and differ/},
          {[m_cost: 16, dummy_costs: [[m_cost: 15], [m_cost: 15, t_cost: 2]]],
           ~r/distinct and differ/},
          {[dummy_costs: [[m_cost: 2]]], ~r/:dummy_costs m_cost/},
          {[dummy_costs: [[m_cost: 16]]], ~r/:dummy_costs m_cost/},
          {[dummy_costs: [[m_cost: "15"]]], ~r/:dummy_costs m_cost/},
          {[dummy_costs: [[t_cost: 0]]], ~r/:dummy_costs t_cost/},
          {[dummy_costs: [[t_cost: 3]]], ~r/:dummy_costs t_cost/},
          {[dummy_costs: [[parallelism: 0]]], ~r/:dummy_costs parallelism/},
          {[dummy_costs: [[parallelism: 2]]], ~r/:dummy_costs parallelism/},
          {[verification_budget: [parallelism: 2], dummy_costs: [[m_cost: 3, parallelism: 2]]],
           ~r/at least 8 \* parallelism/}
        ] do
      assert_raise ArgumentError, message, fn -> Argon2id.validate_options!(options) end
    end

    # The full budget range is available to hosts that opt in explicitly.
    assert :ok =
             Argon2id.validate_options!(
               verification_budget: [m_cost: 21, t_cost: 16, parallelism: 8],
               dummy_costs: [
                 [m_cost: 14, t_cost: 1, parallelism: 1],
                 [m_cost: 4, parallelism: 2],
                 [m_cost: 17, t_cost: 3]
               ]
             )
  end

  test "the adapter reports a missing backend in-process" do
    assert_raise ArgumentError, ~r/requires the :argon2_elixir dependency/, fn ->
      Argon2id.validate_options!(backend: Digestif.MissingArgon2Backend)
    end

    assert_raise ArgumentError, ~r/:backend must be a module/, fn ->
      Argon2id.validate_options!(backend: "not-a-module")
    end
  end

  test "hash/2 raises if the backend returns an unexpected non-Argon2id encoding" do
    defmodule UnexpectedArgon2Backend do
      def hash_pwd_salt(_password, _options), do: "$argon2i$v=19$m=32768,t=2,p=1$aa$bb"
      def verify_pass(_password, _hash), do: false
      def no_user_verify(_options), do: false
    end

    assert_raise ArgumentError, ~r/unexpected non-Argon2id hash/, fn ->
      Argon2id.hash("secret", Keyword.put(@test_options, :backend, UnexpectedArgon2Backend))
    end
  end

  test "passwords exceeding the maximum byte ceiling are rejected" do
    max_bytes = Digestif.Hasher.max_password_bytes()
    at_limit = String.duplicate("a", max_bytes)
    over_limit = at_limit <> "a"

    assert {:ok, encoded} = Argon2id.hash(at_limit, @test_options)
    assert Argon2id.verify(at_limit, encoded, @test_options)

    assert_raise ArgumentError, ~r/#{max_bytes} bytes/, fn ->
      Argon2id.hash(over_limit, @test_options)
    end

    Process.register(self(), :argon2_backend_probe)

    on_exit(fn ->
      Process.whereis(:argon2_backend_probe) && Process.unregister(:argon2_backend_probe)
    end)

    recording_opts = Keyword.put(@test_options, :backend, Digestif.RecordingArgon2Backend)
    refute Argon2id.verify(over_limit, encoded, recording_opts)
    assert_received {:argon2_backend, :no_user_verify}
    refute_received {:argon2_backend, {:verify_pass, _}}
  end

  test "embedded NUL bytes and leading-zero parameters fail closed at preflight" do
    password = "correct horse battery staple"
    assert {:ok, encoded} = Argon2id.hash(password, @test_options)

    nul_suffixed = encoded <> <<0>> <> "injected_garbage"
    leading_zero = String.replace(encoded, "m=32768", "m=00032768")

    for malformed <- [nul_suffixed, leading_zero] do
      refute Argon2id.verify(password, malformed, @test_options)
      assert Argon2id.needs_rehash?(malformed, @test_options)
    end

    Process.register(self(), :argon2_backend_probe)

    on_exit(fn ->
      Process.whereis(:argon2_backend_probe) && Process.unregister(:argon2_backend_probe)
    end)

    recording_opts = Keyword.put(@test_options, :backend, Digestif.RecordingArgon2Backend)

    for malformed <- [nul_suffixed, leading_zero] do
      refute Argon2id.verify(password, malformed, recording_opts)
      assert_received {:argon2_backend, :no_user_verify}
      refute_received {:argon2_backend, {:verify_pass, _}}
    end
  end

  test "operational native errors from the real backend are re-raised rather than masked" do
    defmodule FailingArgon2Backend do
      def hash_pwd_salt(_password, _options), do: raise("unused")

      def verify_pass(_password, phc_hash) do
        case Process.get(:failing_argon2_message) do
          message when is_binary(message) -> raise ArgumentError, message
          nil -> phc_hash == "never"
        end
      end

      def no_user_verify(_options) do
        send(self(), :argon2_dummy_called)
        false
      end
    end

    assert {:ok, encoded} = Argon2id.hash("secret", @test_options)
    opts = Keyword.put(@test_options, :backend, FailingArgon2Backend)

    # Pin directly against argon2.h codes via Argon2.Base.error_nif/1:
    # ARGON2_MEMORY_ALLOCATION_ERROR = -22, ARGON2_THREAD_FAIL = -33
    for code <- [-22, -33] do
      message = code |> Argon2.Base.error_nif() |> List.to_string()
      Process.put(:failing_argon2_message, message)

      assert_raise ArgumentError, message, fn ->
        Argon2id.verify("secret", encoded, opts)
      end

      refute_received :argon2_dummy_called
    end

    Process.put(:failing_argon2_message, "Decoding failed")
    refute Argon2id.verify("secret", encoded, opts)
    assert_received :argon2_dummy_called
  end

  defmodule CostTrackingArgon2Backend do
    def hash_pwd_salt(_password, _options), do: raise("unused")

    def verify_pass(password, phc_hash) do
      [m, t, p] =
        Regex.run(~r/m=(\d+),t=(\d+),p=(\d+)/, phc_hash, capture: :all_but_first)
        |> Enum.map(&String.to_integer/1)

      case Process.get(:cost_tracking_argon2_mode) do
        :decode_error ->
          raise ArgumentError, "Decoding failed"

        :non_boolean ->
          send(self(), {:argon2_work, {:verify, {m, t, p}}})
          :unexpected

        nil ->
          send(self(), {:argon2_work, {:verify, {m, t, p}}})
          password == "match"
      end
    end

    def no_user_verify(options) do
      key =
        {Bitwise.bsl(1, Keyword.fetch!(options, :m_cost)), Keyword.fetch!(options, :t_cost),
         Keyword.fetch!(options, :parallelism)}

      send(self(), {:argon2_work, {:dummy, key}})
      false
    end
  end

  test "dummy_costs aligns failed-login profile sets across active Argon2id costs" do
    salt = Base.encode64(:binary.copy(<<1>>, 16), padding: false)
    tag = Base.encode64(:binary.copy(<<2>>, 32), padding: false)
    hash_for = fn m, t, p -> "$argon2id$v=19$m=#{m},t=#{t},p=#{p}$#{salt}$#{tag}" end

    opts = [
      backend: CostTrackingArgon2Backend,
      m_cost: 16,
      t_cost: 3,
      parallelism: 1,
      verification_budget: [m_cost: 17, parallelism: 2],
      dummy_costs: [[m_cost: 15, t_cost: 2], [m_cost: 17, t_cost: 2]]
    ]

    expected_multiset = Enum.sort([{65_536, 3, 1}, {32_768, 2, 1}, {131_072, 2, 1}])

    drain_work = fn ->
      Stream.repeatedly(fn ->
        receive do
          {:argon2_work, entry} -> entry
        after
          0 -> :done
        end
      end)
      |> Enum.take_while(&(&1 != :done))
    end

    refute Argon2id.no_user_verify("wrong", opts)
    no_user_work = drain_work.()
    assert Enum.all?(no_user_work, &match?({:dummy, _}, &1))
    assert Enum.sort(Enum.map(no_user_work, &elem(&1, 1))) == expected_multiset

    # Declared primary, earlier, and stronger in-budget profiles execute the exact
    # same multiset of cost profiles on wrong-password failure.
    for {m, t, p} <- expected_multiset do
      refute Argon2id.verify("wrong", hash_for.(m, t, p), opts)
      work = drain_work.()
      assert Enum.count(work, &match?({:verify, {^m, ^t, ^p}}, &1)) == 1
      assert Enum.sort(Enum.map(work, &elem(&1, 1))) == expected_multiset
    end

    # Successful verification returns immediately without dummy work.
    assert Argon2id.verify("match", hash_for.(32_768, 2, 1), opts)
    assert drain_work.() == [{:verify, {32_768, 2, 1}}]

    # Malformed, over-budget, oversized, and non-operational backend errors run all profiles.
    oversized = String.duplicate("a", Digestif.Hasher.max_password_bytes() + 1)

    for call <- [
          fn -> Argon2id.verify("wrong", "malformed", opts) end,
          fn -> Argon2id.verify("wrong", hash_for.(262_144, 3, 1), opts) end,
          fn -> Argon2id.verify(oversized, hash_for.(32_768, 2, 1), opts) end
        ] do
      refute call.()
      assert Enum.sort(Enum.map(drain_work.(), &elem(&1, 1))) == expected_multiset
    end

    Process.put(:cost_tracking_argon2_mode, :decode_error)
    refute Argon2id.verify("wrong", hash_for.(32_768, 2, 1), opts)
    assert Enum.sort(Enum.map(drain_work.(), &elem(&1, 1))) == expected_multiset
    Process.delete(:cost_tracking_argon2_mode)

    # Undeclared weaker (including non-power-of-two) and higher-parallelism hashes
    # execute all configured dummy profiles so they do not fast-fail.
    for {m, t, p} <- [{16_384, 1, 1}, {19_456, 2, 1}, {65_536, 3, 2}] do
      refute Argon2id.verify("wrong", hash_for.(m, t, p), opts)
      work = drain_work.()
      assert {:verify, {m, t, p}} in work
      dummies = for {:dummy, key} <- work, do: key
      assert Enum.sort(dummies) == expected_multiset
    end

    # Undeclared stronger hash with no higher parallelism skips the primary dummy profile.
    refute Argon2id.verify("wrong", hash_for.(131_072, 3, 1), opts)
    work = drain_work.()
    assert {:verify, {131_072, 3, 1}} in work
    dummies = for {:dummy, key} <- work, do: key
    assert Enum.sort(dummies) == Enum.sort([{32_768, 2, 1}, {131_072, 2, 1}])

    # Non-boolean backend results pass through so Hasher can enforce its contract.
    Process.put(:cost_tracking_argon2_mode, :non_boolean)
    assert Argon2id.verify("wrong", hash_for.(32_768, 2, 1), opts) == :unexpected
    assert drain_work.() == [{:verify, {32_768, 2, 1}}]
    Process.delete(:cost_tracking_argon2_mode)
  end

  test "real Argon2 backend executes below-floor dummy_costs cleanly while migrating" do
    legacy_hash =
      Argon2.Base.hash_password(
        "correct horse battery staple",
        :crypto.strong_rand_bytes(16),
        m_cost: 10,
        t_cost: 1,
        parallelism: 1,
        hashlen: 32
      )

    opts = [m_cost: 15, t_cost: 2, parallelism: 1, dummy_costs: [[m_cost: 10, t_cost: 1]]]
    assert {:ok, current_hash} = Argon2id.hash("correct horse battery staple", opts)
    assert String.starts_with?(current_hash, "$argon2id$v=19$m=32768,t=2,p=1$")
    assert Argon2id.verify("correct horse battery staple", legacy_hash, opts)
    assert Argon2id.needs_rehash?(legacy_hash, opts)
    refute Argon2id.needs_rehash?(current_hash, opts)
    refute Argon2id.verify("wrong", legacy_hash, opts)
    refute Argon2id.verify("wrong", current_hash, opts)
    refute Argon2id.no_user_verify("wrong", opts)
  end
end
