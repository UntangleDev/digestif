defmodule Digestif.Telemetry do
  @moduledoc false

  # Owns Telemetry event names and safe metadata construction for Digestif.
  #
  # Nothing here ever attaches passwords, stored hashes, salts, digests, or
  # adapter options to measurements or metadata: callers may forward telemetry
  # metadata directly to logs or metrics pipelines.
  #
  # Unlike :telemetry.span/3, this module redacts exception reasons and
  # stacktrace argument lists before emitting :exception events, because
  # function_clause and BIF/NIF badarg frames carry runtime argument values
  # (the plaintext password and stored hash). The re-raised exception itself is
  # untouched and still carries whatever the BEAM puts in it.

  @doc false
  @spec span_hash(module(), (-> result)) :: result when result: var
  def span_hash(module, fun) when is_atom(module) and is_function(fun, 0) do
    metadata = %{algorithm: algorithm_id(module)}
    span([:digestif, :hash], metadata, fn -> {fun.(), metadata} end)
  end

  @doc false
  @spec span_verify(module(), boolean(), (-> {:ok, term()} | :error)) :: {:ok, term()} | :error
  def span_verify(module, legacy?, fun)
      when is_atom(module) and is_boolean(legacy?) and is_function(fun, 0) do
    start_metadata = %{algorithm: algorithm_id(module), legacy?: legacy?}

    span([:digestif, :verify], start_metadata, fn ->
      result = fun.()
      outcome = if match?({:ok, _hasher}, result), do: :ok, else: :error
      {result, Map.put(start_metadata, :outcome, outcome)}
    end)
  end

  @doc false
  @spec span_no_user_verify(module(), (-> false)) :: false
  def span_no_user_verify(module, fun) when is_atom(module) and is_function(fun, 0) do
    metadata = %{algorithm: algorithm_id(module)}
    span([:digestif, :no_user_verify], metadata, fn -> {fun.(), metadata} end)
  end

  defp span(event_prefix, start_metadata, fun) do
    span_context = make_ref()
    start_time = System.monotonic_time()
    start_meta = Map.put(start_metadata, :telemetry_span_context, span_context)

    :telemetry.execute(
      event_prefix ++ [:start],
      %{monotonic_time: start_time, system_time: System.system_time()},
      start_meta
    )

    try do
      {result, stop_metadata} = fun.()
      stop_time = System.monotonic_time()

      :telemetry.execute(
        event_prefix ++ [:stop],
        %{duration: stop_time - start_time, monotonic_time: stop_time},
        Map.put(stop_metadata, :telemetry_span_context, span_context)
      )

      result
    catch
      kind, reason ->
        stacktrace = __STACKTRACE__
        stop_time = System.monotonic_time()

        exception_meta =
          Map.merge(start_meta, %{
            kind: kind,
            reason: redact_reason(reason),
            stacktrace: redact_args(stacktrace)
          })

        :telemetry.execute(
          event_prefix ++ [:exception],
          %{duration: stop_time - start_time, monotonic_time: stop_time},
          exception_meta
        )

        :erlang.raise(kind, reason, stacktrace)
    end
  end

  # function_clause and BIF/NIF badarg frames carry runtime arguments (the
  # password and stored hash). Keep module/function/arity/location, drop values.
  defp redact_args(stacktrace) do
    Enum.map(stacktrace, fn
      {module, function, args, location} when is_list(args) ->
        {module, function, length(args), location}

      frame ->
        frame
    end)
  end

  # Exception messages and error terms ({:badmatch, val}, {:case_clause, val})
  # can embed whatever was being matched. Report only the type/tag.
  defp redact_reason(%{__exception__: true} = exception), do: exception.__struct__
  defp redact_reason(reason) when is_atom(reason), do: reason

  defp redact_reason(reason) when is_tuple(reason) and is_atom(elem(reason, 0)),
    do: elem(reason, 0)

  defp redact_reason(_reason), do: :redacted

  defp algorithm_id(module) do
    if function_exported?(module, :algorithm, 0), do: module.algorithm(), else: nil
  end
end
