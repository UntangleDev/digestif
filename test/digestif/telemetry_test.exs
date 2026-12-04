defmodule Digestif.TelemetryTest do
  use ExUnit.Case, async: false

  alias Digestif.{Hasher, PBKDF2, TestHasher}

  defmodule UnnamedPrimaryHasher do
    @behaviour Digestif.Hasher

    @impl true
    def hash(_value, _options), do: {:ok, "$unnamed$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule BrokenVerifyHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "broken-telemetry"

    @impl true
    def hash(_value, _options), do: {:ok, "$broken-telemetry$hash"}

    @impl true
    def verify(_value, _encoded_hash, _options), do: :not_a_boolean

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule ClauseGapCustomHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "custom"

    @impl true
    def hash(password, _options), do: {:ok, "$custom$" <> password}

    # Deliberately omits a fallback clause to simulate a custom hasher raising
    # FunctionClauseError with [password, encoded_hash, options] in the top frame.
    @impl true
    def verify(_password, "$custom$" <> _rest, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  defmodule SecretFaultHasher do
    @behaviour Digestif.Hasher

    @impl true
    def algorithm, do: "secret-fault"

    @impl true
    def hash(password, mode: :badmatch) do
      :expected = password
      {:ok, "$secret-fault$unreachable"}
    end

    def hash(password, mode: :throw), do: throw(password)
    def hash(password, mode: :throw_tuple), do: throw({:bad_payload, password})
    def hash(_password, mode: :exit_atom), do: exit(:shutdown)

    @impl true
    def verify(_value, _encoded_hash, _options), do: false

    @impl true
    def no_user_verify(_value, _options), do: false
  end

  @events [
    [:digestif, :hash, :start],
    [:digestif, :hash, :stop],
    [:digestif, :hash, :exception],
    [:digestif, :verify, :start],
    [:digestif, :verify, :stop],
    [:digestif, :verify, :exception],
    [:digestif, :no_user_verify, :start],
    [:digestif, :no_user_verify, :stop],
    [:digestif, :no_user_verify, :exception]
  ]

  def handle_event(event, measurements, metadata, test_pid) do
    send(test_pid, {:telemetry_event, event, measurements, metadata})
  end

  setup do
    original_hasher = Application.get_env(:digestif, :hasher)
    original_legacy = Application.get_env(:digestif, :legacy_hashers)
    handler_id = {__MODULE__, make_ref()}

    :ok =
      :telemetry.attach_many(
        handler_id,
        @events,
        &__MODULE__.handle_event/4,
        self()
      )

    on_exit(fn ->
      :telemetry.detach(handler_id)
      restore_env(:hasher, original_hasher)
      restore_env(:legacy_hashers, original_legacy)
    end)

    Application.put_env(:digestif, :hasher, {TestHasher, []})
    Application.put_env(:digestif, :legacy_hashers, [{PBKDF2, []}])
    :ok
  end

  test "hash/1, verify?/2, and no_user_verify/1 emit span events with non-sensitive metadata" do
    password = "SUPER_SECRET_TELEMETRY_PASSWORD"

    encoded = Digestif.hash(password)

    assert_received {:telemetry_event, [:digestif, :hash, :start], start_m, start_meta}
    assert is_integer(start_m.system_time)
    assert Map.delete(start_meta, :telemetry_span_context) == %{algorithm: "test-sha256"}

    assert_received {:telemetry_event, [:digestif, :hash, :stop], stop_m, stop_meta}
    assert is_integer(stop_m.duration)
    assert Map.delete(stop_meta, :telemetry_span_context) == %{algorithm: "test-sha256"}
    refute_secret_leaked({start_m, start_meta, stop_m, stop_meta}, password, encoded)

    assert Digestif.verify?(password, encoded)

    assert_received {:telemetry_event, [:digestif, :verify, :start], _,
                     %{algorithm: "test-sha256", legacy?: false}}

    assert_received {:telemetry_event, [:digestif, :verify, :stop], verify_m, verify_meta}
    assert is_integer(verify_m.duration)

    assert Map.delete(verify_meta, :telemetry_span_context) == %{
             algorithm: "test-sha256",
             legacy?: false,
             outcome: :ok
           }

    refute_secret_leaked({verify_m, verify_meta}, password, encoded)

    refute Digestif.verify?("wrong", encoded)

    assert_received {:telemetry_event, [:digestif, :verify, :stop], _,
                     %{algorithm: "test-sha256", legacy?: false, outcome: :error}}

    refute Digestif.no_user_verify(password)

    assert_received {:telemetry_event, [:digestif, :no_user_verify, :start], _,
                     %{algorithm: "test-sha256"}}

    assert_received {:telemetry_event, [:digestif, :no_user_verify, :stop], no_user_m,
                     no_user_meta}

    assert is_integer(no_user_m.duration)
    assert Map.delete(no_user_meta, :telemetry_span_context) == %{algorithm: "test-sha256"}
    refute_secret_leaked({no_user_m, no_user_meta}, password, encoded)
  end

  test "verify emits legacy?: true when dispatched to a legacy hasher" do
    password = "LEGACY_SECRET_PASSWORD"
    {:ok, legacy_hash} = PBKDF2.hash(password, [])

    assert Digestif.verify?(password, legacy_hash)

    assert_received {:telemetry_event, [:digestif, :verify, :start], _,
                     %{algorithm: "pbkdf2-sha256", legacy?: true}}

    assert_received {:telemetry_event, [:digestif, :verify, :stop], stop_m, stop_meta}

    assert Map.delete(stop_meta, :telemetry_span_context) == %{
             algorithm: "pbkdf2-sha256",
             legacy?: true,
             outcome: :ok
           }

    refute_secret_leaked({stop_m, stop_meta}, password, legacy_hash)
  end

  test "primary hashers omitting algorithm/0 report algorithm: nil and exceptions emit exception spans" do
    Application.put_env(:digestif, :hasher, {UnnamedPrimaryHasher, []})
    Application.delete_env(:digestif, :legacy_hashers)

    _hash = Digestif.hash("secret")
    assert_received {:telemetry_event, [:digestif, :hash, :stop], _, %{algorithm: nil}}

    assert_raise RuntimeError, ~r/non-boolean/, fn ->
      Hasher.verify_with_hashers("secret", "$broken-telemetry$hash", {BrokenVerifyHasher, []}, [])
    end

    assert_received {:telemetry_event, [:digestif, :verify, :exception], exc_m, exc_meta}
    assert is_integer(exc_m.duration)
    assert exc_meta.algorithm == "broken-telemetry"
    assert exc_meta.legacy? == false
    assert exc_meta.kind == :error
    assert exc_meta.reason == RuntimeError
    refute String.contains?(inspect(exc_meta), "secret")
  end

  test "exception events redact stacktrace arguments and error payloads" do
    password = "hunter2-TOP-SECRET"
    foreign_hash = "$other$foreign-hash"
    Application.put_env(:digestif, :hasher, {ClauseGapCustomHasher, []})
    Application.delete_env(:digestif, :legacy_hashers)

    assert_raise FunctionClauseError, fn ->
      Digestif.verify?(password, foreign_hash)
    end

    assert_received {:telemetry_event, [:digestif, :verify, :exception], exc_m, exc_meta}
    assert is_integer(exc_m.duration)
    assert exc_meta.kind == :error
    assert exc_meta.reason == :function_clause
    assert [{ClauseGapCustomHasher, :verify, 3, _location} | _rest] = exc_meta.stacktrace
    refute_secret_leaked({exc_m, exc_meta}, password, foreign_hash)

    Application.put_env(:digestif, :hasher, {SecretFaultHasher, [mode: :badmatch]})

    assert_raise MatchError, fn -> Digestif.hash(password) end
    assert_received {:telemetry_event, [:digestif, :hash, :exception], m1, meta1}
    assert meta1.reason == :badmatch
    refute String.contains?(inspect({m1, meta1}), password)

    Application.put_env(:digestif, :hasher, {SecretFaultHasher, [mode: :throw]})
    assert catch_throw(Digestif.hash(password)) == password
    assert_received {:telemetry_event, [:digestif, :hash, :exception], m2, meta2}
    assert meta2.kind == :throw
    assert meta2.reason == :redacted
    refute String.contains?(inspect({m2, meta2}), password)

    Application.put_env(:digestif, :hasher, {SecretFaultHasher, [mode: :throw_tuple]})
    assert catch_throw(Digestif.hash(password)) == {:bad_payload, password}
    assert_received {:telemetry_event, [:digestif, :hash, :exception], m2b, meta2b}
    assert meta2b.kind == :throw
    assert meta2b.reason == :bad_payload
    refute String.contains?(inspect({m2b, meta2b}), password)

    Application.put_env(:digestif, :hasher, {SecretFaultHasher, [mode: :exit_atom]})
    assert catch_exit(Digestif.hash(password)) == :shutdown
    assert_received {:telemetry_event, [:digestif, :hash, :exception], _m3, meta3}
    assert meta3.kind == :exit
    assert meta3.reason == :shutdown
  end

  test "oversized passwords emit a single verify span without nesting no_user_verify" do
    encoded = Digestif.hash("valid")
    assert_received {:telemetry_event, [:digestif, :hash, :start], _, _}
    assert_received {:telemetry_event, [:digestif, :hash, :stop], _, _}

    oversized = String.duplicate("a", Hasher.max_password_bytes() + 1)
    refute Digestif.verify?(oversized, encoded)

    assert_received {:telemetry_event, [:digestif, :verify, :start], _,
                     %{algorithm: "test-sha256", legacy?: false}}

    assert_received {:telemetry_event, [:digestif, :verify, :stop], _,
                     %{algorithm: "test-sha256", legacy?: false, outcome: :error}}

    refute_received {:telemetry_event, [:digestif, :no_user_verify, _], _, _}
  end

  defp refute_secret_leaked(payload, password, encoded_hash) do
    rendered = inspect(payload)
    refute String.contains?(rendered, password)
    refute String.contains?(rendered, encoded_hash)
  end

  defp restore_env(key, nil), do: Application.delete_env(:digestif, key)
  defp restore_env(key, value), do: Application.put_env(:digestif, key, value)
end
