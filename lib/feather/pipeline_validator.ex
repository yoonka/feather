defmodule Feather.PipelineValidator do
  @moduledoc """
  Checks a pipeline before Feather uses it, so a configuration mistake
  stops Feather at startup instead of quietly changing how mail is
  handled.

  Without this, a misspelled transformer module is skipped on every
  message: an alias that is never expanded, or a `HeaderSanitizer` that
  never strips forged `Authentication-Results`, with nothing in the log.

  It is opt-in: with `validate_pipeline: true` in `server.exs`,
  `Feather.ConfigLoader` runs it on `pipeline.exs` at startup, where a
  failure stops Feather, and on every hot reload, where a failure keeps
  the running pipeline. Turn it on after checking your pipeline passes,
  for example from the release's remote console:

      {pipeline, _} = Code.eval_file("/etc/feather/pipeline.exs")
      Feather.PipelineValidator.validate(pipeline)

  ## What is checked

    * Each pipeline entry is `{Module, options}`, `options` a keyword
      list, and `Module` exists and is an adapter (has `init_session/1`).
    * An adapter given `:transformers` uses
      `FeatherAdapters.Transformers.Transformable`; other adapters would
      ignore them.
    * Each transformer is `Module` or `{Module, options}`, and `Module`
      exists and has `transform/2` or `transform_data/4`.
    * Each value of a `:routes` map (as in
      `FeatherAdapters.Routing.ByDomain`) is itself an adapter entry, and
      is checked the same way.
  """

  @doc """
  Returns `:ok`, or `{:error, problems}`: one line per problem, saying
  where it is, e.g.

      pipeline[2] FeatherAdapters.Routing.ByDomain → routes["example.com"] FeatherAdapters.Delivery.LMTPDelivery → transformers[0]: FeatherAdapters.Transformers.SimpleAliasResolver does not exist
  """
  @spec validate(term()) :: :ok | {:error, [String.t()]}
  def validate(pipeline) when is_list(pipeline) do
    problems =
      pipeline
      |> Enum.with_index()
      |> Enum.flat_map(fn {entry, i} -> adapter(entry, "pipeline[#{i}]") end)

    if problems == [], do: :ok, else: {:error, problems}
  end

  def validate(other),
    do: {:error, ["pipeline: expected a list of {Module, options}, got #{inspect(other)}"]}

  @doc """
  Like `validate/1`, but raises `ArgumentError` listing every problem.
  """
  @spec validate!(term()) :: :ok
  def validate!(pipeline) do
    case validate(pipeline) do
      :ok ->
        :ok

      {:error, problems} ->
        raise ArgumentError,
              "invalid pipeline:\n" <> Enum.map_join(problems, "\n", &("  * " <> &1))
    end
  end

  # ---- Adapters -------------------------------------------------------------

  defp adapter({mod, opts}, path) when is_atom(mod) do
    path = "#{path} #{inspect(mod)}"

    cond do
      not Keyword.keyword?(opts) ->
        ["#{path}: options must be a keyword list, got #{inspect(opts)}"]

      not Code.ensure_loaded?(mod) ->
        ["#{path}: #{inspect(mod)} does not exist"]

      not function_exported?(mod, :init_session, 1) ->
        ["#{path}: #{inspect(mod)} is not an adapter (it has no init_session/1)"]

      true ->
        transformers(mod, opts, path) ++ routes(opts, path)
    end
  end

  defp adapter(mod, path) when is_atom(mod),
    do: ["#{path}: expected {#{inspect(mod)}, options}, got the bare module #{inspect(mod)}"]

  defp adapter(other, path),
    do: ["#{path}: expected {Module, options}, got #{inspect(other)}"]

  # ---- Transformers ---------------------------------------------------------

  defp transformers(mod, opts, path) do
    case Keyword.fetch(opts, :transformers) do
      :error ->
        []

      {:ok, list} when is_list(list) ->
        if function_exported?(mod, :transform_meta, 2) do
          list
          |> Enum.with_index()
          |> Enum.flat_map(fn {spec, i} -> transformer(spec, "#{path} → transformers[#{i}]") end)
        else
          [
            "#{path}: #{inspect(mod)} does not take :transformers (it does not use " <>
              "FeatherAdapters.Transformers.Transformable), so they would be ignored"
          ]
        end

      {:ok, other} ->
        ["#{path}: :transformers must be a list, got #{inspect(other)}"]
    end
  end

  defp transformer({mod, opts}, path) when is_atom(mod) and is_list(opts),
    do: transformer(mod, path)

  defp transformer(mod, path) when is_atom(mod) do
    cond do
      not Code.ensure_loaded?(mod) ->
        ["#{path}: #{inspect(mod)} does not exist"]

      not (function_exported?(mod, :transform, 2) or function_exported?(mod, :transform_data, 4)) ->
        [
          "#{path}: #{inspect(mod)} is not a transformer (it has neither transform/2 nor transform_data/4)"
        ]

      true ->
        []
    end
  end

  defp transformer(other, path),
    do: ["#{path}: expected Module or {Module, options}, got #{inspect(other)}"]

  # ---- Routes ---------------------------------------------------------------

  defp routes(opts, path) do
    case Keyword.fetch(opts, :routes) do
      {:ok, routes} when is_map(routes) ->
        routes
        |> Enum.sort_by(fn {key, _} -> {is_atom(key), inspect(key)} end)
        |> Enum.flat_map(fn {key, spec} -> adapter(spec, "#{path} → routes[#{inspect(key)}]") end)

      _ ->
        []
    end
  end
end
