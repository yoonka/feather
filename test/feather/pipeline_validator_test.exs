defmodule Feather.PipelineValidatorTest do
  use ExUnit.Case, async: true

  alias Feather.PipelineValidator

  defmodule PlainAdapter do
    @moduledoc false
    @behaviour FeatherAdapters.Adapter
    @impl true
    def init_session(opts), do: Map.new(opts)
  end

  @alias_resolver FeatherAdapters.Transformers.Simple.AliasResolver
  @by_domain FeatherAdapters.Routing.ByDomain
  @lmtp FeatherAdapters.Delivery.LMTPDelivery

  defp problems(pipeline) do
    case PipelineValidator.validate(pipeline) do
      :ok -> []
      {:error, problems} -> problems
    end
  end

  test "a valid pipeline with routes and transformers" do
    pipeline = [
      {PlainAdapter, []},
      {@by_domain,
       transformers: [{@alias_resolver, aliases: %{}}],
       routes: %{
         "example.com" =>
           {@lmtp,
            host: "127.0.0.1", transformers: [FeatherAdapters.Transformers.ReturnPathInjector]},
         :default => {FeatherAdapters.Delivery.SimpleRejectDelivery, []}
       }}
    ]

    assert PipelineValidator.validate(pipeline) == :ok
  end

  test "a misspelled transformer inside a route, with where it is" do
    pipeline = [
      {@by_domain,
       routes: %{
         "example.com" =>
           {@lmtp,
            transformers: [{FeatherAdapters.Transformers.SimpleAliasResolver, aliases: %{}}]}
       }}
    ]

    assert problems(pipeline) == [
             "pipeline[0] FeatherAdapters.Routing.ByDomain → routes[\"example.com\"] " <>
               "FeatherAdapters.Delivery.LMTPDelivery → transformers[0]: " <>
               "FeatherAdapters.Transformers.SimpleAliasResolver does not exist"
           ]
  end

  test "an adapter module that does not exist" do
    assert [problem] = problems([{FeatherAdapters.Auth.Nope, []}])

    assert problem =~
             "pipeline[0] FeatherAdapters.Auth.Nope: FeatherAdapters.Auth.Nope does not exist"
  end

  test "a module that is not an adapter" do
    assert [problem] = problems([{@alias_resolver, []}])
    assert problem =~ "is not an adapter (it has no init_session/1)"
  end

  test "transformers given to an adapter that would ignore them" do
    assert [problem] = problems([{PlainAdapter, transformers: [{@alias_resolver, []}]}])
    assert problem =~ "does not take :transformers"
    assert problem =~ "would be ignored"
  end

  test "a transformer that is not a transformer" do
    assert [problem] = problems([{@lmtp, transformers: [String]}])
    assert problem =~ "transformers[0]: String is not a transformer"
  end

  test "malformed entries" do
    assert [bare] = problems([{@by_domain, routes: %{"example.com" => @lmtp}}])

    assert bare =~
             ~s(routes["example.com"]: expected {FeatherAdapters.Delivery.LMTPDelivery, options}, got the bare module)

    assert [opts] = problems([{PlainAdapter, %{a: 1}}])
    assert opts =~ "options must be a keyword list"

    assert [entry] = problems(["not an adapter"])
    assert entry =~ "pipeline[0]: expected {Module, options}"

    assert [transformer] = problems([{@lmtp, transformers: [{"x", []}]}])
    assert transformer =~ "expected Module or {Module, options}"

    assert {:error, [_]} = PipelineValidator.validate(:nope)
  end

  test "every problem is reported, not just the first" do
    pipeline = [{FeatherAdapters.Nope.A, []}, {PlainAdapter, []}, {FeatherAdapters.Nope.B, []}]
    assert [a, b] = problems(pipeline)
    assert a =~ "pipeline[0]"
    assert b =~ "pipeline[2]"
  end

  test "validate!/1 raises with the full list" do
    error =
      assert_raise ArgumentError, fn ->
        PipelineValidator.validate!([{FeatherAdapters.Nope.A, []}, {FeatherAdapters.Nope.B, []}])
      end

    assert error.message =~ "invalid pipeline:\n  * pipeline[0]"
    assert error.message =~ "\n  * pipeline[1]"
  end

  describe "config/examples" do
    for path <- Path.wildcard(Path.expand("../../config/examples/*.exs", __DIR__)),
        Path.basename(path) != "server.exs" do
      @path path
      test "#{Path.basename(path)} defines only valid pipelines" do
        {_result, binding} = Code.eval_file(@path)

        pipelines =
          for {name, value} <- binding,
              name |> Atom.to_string() |> String.ends_with?("pipeline"),
              do: {name, value}

        assert pipelines != [], "no *pipeline variable in #{@path}"

        for {name, pipeline} <- pipelines do
          assert PipelineValidator.validate(pipeline) == :ok, "#{name} in #{Path.basename(@path)}"
        end
      end
    end
  end
end
