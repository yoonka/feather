defmodule Feather.ARCConformanceTest do
  @moduledoc """
  Runs ValiMail's ARC validation suite (171 cases) against `Feather.ARC`.
  See test/fixtures/arc_test_suite/README.md.
  """
  use ExUnit.Case, async: true

  @suite Path.expand("../fixtures/arc_test_suite/validation.json", __DIR__)
  @external_resource @suite

  # Cases where the suite follows the ARC drafts rather than RFC 8617.
  @deviations %{
    # The AMS has no c= tag and was signed relaxed/relaxed. The drafts
    # defaulted AMS c= to relaxed; RFC 8617 §4.1.2 makes the AMS a
    # DKIM-Signature, whose default is simple/simple (RFC 6376 §3.5).
    "ams_fields_c_na" => "fail"
  }

  for scenario <- @suite |> File.read!() |> Jason.decode!(),
      {name, case_} <- scenario["tests"] do
    records = Map.new(scenario["txt-records"] || %{}, fn {k, v} -> {String.downcase(k), v} end)

    expected =
      Map.get_lazy(@deviations, name, fn ->
        case case_["cv"] |> to_string() |> String.downcase() do
          "" -> "fail"
          cv -> cv
        end
      end)

    @tag records: records, message: case_["message"], expected: expected
    test "#{scenario["description"]}: #{name} (#{case_["description"]})", ctx do
      resolver = fn name ->
        case Map.fetch(ctx.records, name) do
          {:ok, txt} -> {:ok, [txt]}
          :error -> {:error, :no_key}
        end
      end

      result = Feather.ARC.verify(ctx.message, resolver: resolver)
      assert Atom.to_string(result.result) == ctx.expected, inspect(result.reason)
    end
  end
end
