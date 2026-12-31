defmodule Feather.ARCSealConformanceTest do
  @moduledoc """
  Runs ValiMail's ARC signing suite (17 cases) against `Feather.ARC.seal/2`.
  See test/fixtures/arc_test_suite/README.md.

  The AAR and AMS are compared as the suite's own harness does: all
  whitespace removed, the tags as a set. That includes the AMS `b=`, so
  AMS signatures match dkimpy's byte for byte.

  The seal's tags are compared the same way, except `b=`. The suite's
  seals sign AMS fields written with `b=` on one line; Feather folds it,
  so its seal signs different whitespace and gets a different (equally
  valid) signature. Instead the seal is checked against data the test
  builds itself from RFC 8617 §5.1.1, with the suite's public key.
  """
  use ExUnit.Case, async: true

  alias Feather.DKIM.{Canonicalization, Crypto, Key, Message}

  @suite Path.expand("../fixtures/arc_test_suite/sign.json", __DIR__)
  @external_resource @suite

  for scenario <- @suite |> File.read!() |> Jason.decode!(),
      {name, case_} <- scenario["tests"] do
    @tag scenario: Map.delete(scenario, "tests"), case: case_
    test "#{scenario["description"]}: #{name} (#{case_["description"]})", ctx do
      %{scenario: s, case: t} = ctx
      {:ok, key} = Key.load_private(s["privatekey"])
      [record] = Map.values(s["txt-records"])
      {:ok, %Key{key: public}} = Key.parse_record(record)
      resolver = fn _ -> {:ok, [record]} end

      result =
        Feather.ARC.seal(t["message"],
          domain: s["domain"],
          selector: s["sel"],
          private_key: key,
          timestamp: t["t"],
          headers: String.split(t["sig-headers"], ":"),
          oversign: [],
          authentication_results: consolidate(t["message"], t["srv-id"]),
          resolver: resolver
        )

      if t["AS"] in [nil, ""] do
        # "If a chain is failing, don't add another set."
        assert result == {:error, :chain_failed}
      else
        assert {:ok, sealed} = result
        message = Message.parse(sealed)
        [aar | _] = Message.fields(message, "arc-authentication-results")
        [ams | _] = Message.fields(message, "arc-message-signature")
        [seal | _] = Message.fields(message, "arc-seal")

        assert tag_set(aar) == tag_set(t["AAR"])
        assert tag_set(ams) == tag_set(t["AMS"])
        assert without_b(tag_set(seal)) == without_b(tag_set(t["AS"]))

        cv = Regex.run(~r/cv=(\w+)/, t["AS"]) |> List.last()
        earlier = if cv == "fail", do: [], else: earlier_sets(t["message"])

        data =
          IO.iodata_to_binary([
            Enum.map(earlier ++ [aar, ams], &Canonicalization.header(:relaxed, &1)),
            Canonicalization.signature_field(:relaxed, seal)
          ])

        [_, b] = Regex.run(~r/;\s*b=([^;]*)/, Message.value(seal))
        signature = b |> String.replace(~r/\s/, "") |> Base.decode64!()
        assert Crypto.verify(:rsa_sha256, data, signature, public)
      end
    end
  end

  # The suite's README: the results of every Authentication-Results field
  # with our authserv-id, in order, in one AAR.
  defp consolidate(raw, srv_id) do
    results =
      raw
      |> Message.parse()
      |> Message.fields("authentication-results")
      |> Enum.flat_map(fn field ->
        [id | results] = field |> Message.value() |> String.split(";")

        if String.downcase(String.trim(id)) == String.downcase(srv_id),
          do: Enum.map(results, &(&1 |> String.replace(~r/\s+/, " ") |> String.trim())),
          else: []
      end)
      |> Enum.reject(&(&1 == ""))

    srv_id <> "; " <> Enum.join(results, ";\r\n\t")
  end

  # The fields of sets 1..N already on the message: AAR, AMS, AS per set.
  defp earlier_sets(raw) do
    message = Message.parse(raw)
    n = Message.count(message, "arc-seal")

    for i <- 1..n//1, name <- ~w(arc-authentication-results arc-message-signature arc-seal) do
      message
      |> Message.fields(name)
      |> Enum.find(&Regex.match?(~r/i=#{i};/, &1))
    end
  end

  # The suite harness's comparison: whitespace removed, split on ";".
  defp tag_set(field) do
    value = if field =~ ~r/\A[A-Za-z-]+:/, do: Message.value(field), else: field
    value |> String.replace(~r/\s/, "") |> String.split(";") |> MapSet.new()
  end

  defp without_b(set), do: MapSet.reject(set, &String.starts_with?(&1, "b="))
end
