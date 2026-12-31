Code.require_file("../support/arc_sealer.exs", __DIR__)

defmodule FeatherAdapters.DMARCArcOverrideTest do
  @moduledoc """
  DMARC failures waived when a trusted ARC sealer recorded a pass
  (`:trusted_arc_sealers`), in both DMARC adapters.
  """
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog

  alias Feather.ARC
  alias Feather.ARC.Set
  alias Feather.DKIM.Key
  alias Feather.Test.ARCSealer, as: Sealer

  # Forwarded by a list: SPF and DKIM no longer align with bank.example.
  @message "From: Bank <ceo@bank.example>\r\nTo: list@lists.example.org\r\nSubject: Statement\r\n\r\nHello.\r\n"
  @list_ar "mx.lists.example.org; spf=pass smtp.mailfrom=bank.example; dmarc=pass (p=reject) header.from=bank.example"

  setup_all do
    {:ok, list} = Key.ed25519_private(:crypto.strong_rand_bytes(32))
    {:ok, other} = Key.ed25519_private(:crypto.strong_rand_bytes(32))

    records = %{
      "arc._domainkey.lists.example.org" => [Key.record(list)],
      "arc._domainkey.relay.example.net" => [Key.record(other)]
    }

    resolver = fn name ->
      case Map.fetch(records, name) do
        {:ok, txt} -> {:ok, txt}
        :error -> {:error, :no_key}
      end
    end

    %{list: list, other: other, resolver: resolver}
  end

  defp sealed(ctx, ar \\ @list_ar),
    do: Sealer.seal(@message, ctx.list, "lists.example.org", ar: ar)

  defp chain(raw, ctx), do: ARC.verify(raw, resolver: ctx.resolver)

  describe "Feather.ARC.Set.results/1" do
    test "reads methods, results and properties, dropping comments" do
      set = %Set{
        authentication_results:
          "mx.google.com; dkim=pass (2048-bit key; unprotected) header.i=@Example.com header.b=AbC;\r\n" <>
            " spf=pass (google.com: domain of a@b.example (nested) designates 1.2.3.4) smtp.mailfrom=a@b.example;\r\n" <>
            " dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=Example.com"
      }

      assert Set.results(set) == [
               {"dkim", "pass", %{"header.i" => "@Example.com", "header.b" => "AbC"}},
               {"spf", "pass", %{"smtp.mailfrom" => "a@b.example"}},
               {"dmarc", "pass", %{"header.from" => "Example.com"}}
             ]
    end

    test "an authserv-id with no results gives none" do
      assert Set.results(%Set{authentication_results: "mx.example.org; none"}) == []
      assert Set.results(%Set{authentication_results: "mx.example.org"}) == []
    end
  end

  describe "Feather.ARC.Set.strict_results/1" do
    test "a plain AAR reads as results/1 does" do
      set = %Set{authentication_results: @list_ar}
      assert Set.strict_results(set) == {:ok, Set.results(set)}
    end

    test "anything odd is an error" do
      for aar <- [
            # An unbalanced comment or quote after the pass hides what follows.
            "mx.example; dmarc=pass header.from=bank.example (; dmarc=fail header.from=bank.example",
            ~s(mx.example; dmarc=pass header.from=bank.example x="; dmarc=fail),
            "mx.example; dmarc=pass header.from=bank.example ) x",
            "mx.example; dmarc = fail header.from=bank.example; dmarc=pass header.from=bank.example",
            "mx.example; dmarc=pass header.from=evil.example header.from=bank.example",
            "mx.example; dmarc= header.from=bank.example",
            "mx.example; dmarc=pass header.from=bank.example; " <> String.duplicate("x=y ", 1100)
          ] do
        assert Set.strict_results(%Set{authentication_results: aar}) == :error, aar
      end
    end
  end

  describe "Feather.ARC.trusted_sealers!/1" do
    test "a list of domain names, nothing else" do
      assert ARC.trusted_sealers!(["google.com"]) == ["google.com"]
      assert ARC.trusted_sealers!([]) == []

      for bad <- ["google.com", [:google], [""], nil] do
        assert_raise ArgumentError, fn -> ARC.trusted_sealers!(bad) end
      end

      assert_raise ArgumentError, fn ->
        FeatherAdapters.AuthResults.DMARC.init_session(trusted_arc_sealers: "google.com")
      end

      assert_raise ArgumentError, fn ->
        FeatherAdapters.SpamFilters.DMARC.init_filter(trusted_arc_sealers: "google.com")
      end
    end
  end

  describe "Feather.ARC.trusted_dmarc_pass/3" do
    test "an odd AAR from the trusted sealer waives nothing", ctx do
      odd = @list_ar <> " (; dmarc=fail header.from=bank.example"
      result = ctx |> sealed(odd) |> chain(ctx)

      assert %ARC.Result{result: :pass} = result
      assert :error = ARC.trusted_dmarc_pass(result, ["lists.example.org"], "bank.example")
    end

    test "a failed chain is refused before any AAR is read" do
      # A huge AAR in a set whose seal names a trusted domain.
      set = %Set{
        instance: 1,
        seal_domain: "lists.example.org",
        authentication_results:
          "mx; dmarc=pass header.from=bank.example " <> String.duplicate("a", 2_000_000),
        ams: %{length: nil, headers: ["from"]}
      }

      chain = %ARC.Result{result: :fail, sets: [set], temperror: false}

      {micros, result} =
        :timer.tc(fn -> ARC.trusted_dmarc_pass(chain, ["lists.example.org"], "bank.example") end)

      assert result == :error
      assert micros < 50_000
    end

    test "on a long chain, only the examined sets can vouch" do
      # 13 sets whose AMSes validate as far as they were examined: oldest-pass
      # is nil, and sets 2 and up (the newest and the ten below) are known good.
      set = fn i ->
        %Set{
          instance: i,
          seal_domain: "lists.example.org",
          authentication_results: "mx; dmarc=pass header.from=bank.example",
          ams: %{length: nil, headers: ["from"]}
        }
      end

      chain = fn sets ->
        %ARC.Result{result: :pass, instance: 13, oldest_pass: nil, sets: sets, temperror: false}
      end

      assert {:ok, %Set{instance: 3}} =
               ARC.trusted_dmarc_pass(chain.([set.(3)]), ["lists.example.org"], "bank.example")

      assert :error =
               ARC.trusted_dmarc_pass(chain.([set.(2)]), ["lists.example.org"], "bank.example")
    end

    test "a trusted sealer that recorded dmarc=pass for this From domain", ctx do
      result = ctx |> sealed() |> chain(ctx)

      assert {:ok, %Set{seal_domain: "lists.example.org", instance: 1}} =
               ARC.trusted_dmarc_pass(result, ["lists.example.org"], "bank.example")

      # Subdomains of a trusted domain, and case, are fine.
      assert {:ok, _} = ARC.trusted_dmarc_pass(result, ["Example.ORG"], "BANK.example")
    end

    test "nothing without a trusted sealer, a pass, or the same From domain", ctx do
      result = ctx |> sealed() |> chain(ctx)

      assert :error = ARC.trusted_dmarc_pass(result, [], "bank.example")
      assert :error = ARC.trusted_dmarc_pass(result, ["relay.example.net"], "bank.example")
      assert :error = ARC.trusted_dmarc_pass(result, ["notexample.org"], "bank.example")
      assert :error = ARC.trusted_dmarc_pass(result, ["lists.example.org"], "evil.example")

      failed =
        ctx |> sealed("mx.lists.example.org; dmarc=fail header.from=bank.example") |> chain(ctx)

      assert :error = ARC.trusted_dmarc_pass(failed, ["lists.example.org"], "bank.example")

      no_from = ctx |> sealed("mx.lists.example.org; dmarc=pass") |> chain(ctx)
      assert :error = ARC.trusted_dmarc_pass(no_from, ["lists.example.org"], "bank.example")
    end

    test "nothing from a chain that did not validate", ctx do
      broken = ctx |> sealed() |> String.replace("Hello.", "Changed.")
      assert %ARC.Result{result: :fail} = result = chain(broken, ctx)
      assert :error = ARC.trusted_dmarc_pass(result, ["lists.example.org"], "bank.example")
      assert :error = ARC.trusted_dmarc_pass(nil, ["lists.example.org"], "bank.example")
    end

    defp relayed(raw, ctx),
      do: Sealer.seal(raw, ctx.other, "relay.example.net", ar: "relay.example.net; arc=pass")

    test "a trusted earlier set counts while its signature holds", ctx do
      result = ctx |> sealed() |> relayed(ctx) |> chain(ctx)

      assert {:ok, %Set{instance: 1}} =
               ARC.trusted_dmarc_pass(result, ["lists.example.org"], "bank.example")
    end

    test "a trusted set copied onto another message does not", ctx do
      genuine = sealed(ctx)
      [arc_set, _] = String.split(genuine, "From: ", parts: 2)
      forged = arc_set <> "From: CEO <ceo@bank.example>\r\nSubject: Pay this\r\n\r\nNow.\r\n"

      result = forged |> relayed(ctx) |> chain(ctx)
      assert %ARC.Result{result: :pass, oldest_pass: 2} = result
      assert :error = ARC.trusted_dmarc_pass(result, ["lists.example.org"], "bank.example")
    end

    test "nor one whose signature leaves From out", ctx do
      result =
        @message
        |> Sealer.seal(ctx.list, "lists.example.org", ar: @list_ar, headers: ~w(subject))
        |> chain(ctx)

      assert %ARC.Result{result: :pass} = result
      assert :error = ARC.trusted_dmarc_pass(result, ["lists.example.org"], "bank.example")
    end

    # A resolver for which `domain`'s key cannot be looked up.
    defp down(ctx, domain) do
      fn name ->
        if name == "arc._domainkey." <> domain,
          do: {:error, :temperror},
          else: ctx.resolver.(name)
      end
    end

    test "a DNS failure for any of the chain's keys leaves it open", ctx do
      raw = ctx |> sealed() |> relayed(ctx)
      trusted = ["lists.example.org"]

      # relay's: the newest signature. lists': a seal.
      for domain <- ["relay.example.net", "lists.example.org"] do
        result = ARC.verify(raw, resolver: down(ctx, domain))
        assert %ARC.Result{result: :fail, temperror: true} = result
        assert :temperror = ARC.trusted_dmarc_pass(result, trusted, "bank.example")

        # No set would count, whatever its key.
        assert :error = ARC.trusted_dmarc_pass(result, ["other.example"], "bank.example")
        assert :error = ARC.trusted_dmarc_pass(result, trusted, "evil.example")
      end
    end

    test "so does one for the signature of a trusted earlier set", ctx do
      raw = ctx |> sealed() |> relayed(ctx)
      {:ok, calls} = Agent.start_link(fn -> 0 end)

      # lists' key is fetched for its seal first, then for its signature.
      resolver = fn
        "arc._domainkey.lists.example.org" = name ->
          if Agent.get_and_update(calls, &{&1, &1 + 1}) == 0,
            do: ctx.resolver.(name),
            else: {:error, :temperror}

        name ->
          ctx.resolver.(name)
      end

      result = ARC.verify(raw, resolver: resolver)
      assert %ARC.Result{result: :pass, oldest_pass: 2, temperror: true} = result
      assert :temperror = ARC.trusted_dmarc_pass(result, ["lists.example.org"], "bank.example")
    end

    test "a chain that is broken for good stays an error", ctx do
      raw = ctx |> sealed() |> relayed(ctx) |> String.replace("Hello.", "Changed.")
      result = ARC.verify(raw, resolver: down(ctx, "lists.example.org"))
      assert %ARC.Result{result: :fail, temperror: false} = result
      assert :error = ARC.trusted_dmarc_pass(result, ["lists.example.org"], "bank.example")
    end

    test "a result quoted from the client is not the sealer's", ctx do
      trusted = ["lists.example.org"]
      inject = ~s(smtp.helo="x;dmarc=pass header.from=bank.example")

      for ar <- [
            "mx; spf=fail #{inject}; dmarc=fail header.from=evil.example",
            "mx; spf=fail #{inject}",
            ~s(mx; spf=fail smtp.helo="x\\";dmarc=pass header.from=bank.example"),
            ~s(mx; dmarc=pass reason="x header.from=bank.example"),
            "mx; dmarc=fail header.from=bank.example; dmarc=pass header.from=bank.example",
            "mx; dmarc=pass header.from=bank.example; dmarc/1=fail header.from=bank.example"
          ] do
        result = ctx |> sealed(ar) |> chain(ctx)
        assert %ARC.Result{result: :pass} = result
        assert :error = ARC.trusted_dmarc_pass(result, trusted, "bank.example"), ar
      end

      ok = ctx |> sealed("mx; spf=pass #{inject}; dmarc=pass header.from=bank.example")
      assert {:ok, _} = ok |> chain(ctx) |> ARC.trusted_dmarc_pass(trusted, "bank.example")
    end
  end

  describe "AuthResults.DMARC" do
    alias FeatherAdapters.AuthResults.DMARC

    defp run(raw, meta, ctx, opts) do
      state =
        DMARC.init_session(
          opts ++
            [
              on_fail: :reject,
              resolver: ctx.resolver,
              lookup: fn "bank.example", _ -> {:ok, "v=DMARC1; p=reject"} end
            ]
        )

      DMARC.data(raw, meta, state)
    end

    test "rejects without a trusted sealer", ctx do
      raw = sealed(ctx)
      assert {:halt, _, _} = run(raw, %{arc: chain(raw, ctx)}, ctx, [])
    end

    test "waives the failure, records why, and keeps the set", ctx do
      raw = sealed(ctx)

      capture_log(fn ->
        assert {:ok, meta, _} =
                 run(raw, %{arc: chain(raw, ctx)}, ctx,
                   trusted_arc_sealers: ["lists.example.org"]
                 )

        assert [%{method: :dmarc, result: :fail, properties: props}] = meta.auth_results

        assert props == [
                 {"reason", "trusted ARC sealer lists.example.org (i=1) recorded dmarc=pass"},
                 {"header.from", "bank.example"}
               ]

        assert %Set{seal_domain: "lists.example.org"} = meta.dmarc_override
      end)
    end

    test "validates the chain itself when AuthResults.ARC did not run", ctx do
      capture_log(fn ->
        assert {:ok, %{dmarc_override: %Set{}}, _} =
                 run(sealed(ctx), %{}, ctx, trusted_arc_sealers: ["lists.example.org"])
      end)
    end

    test "a chain that could not be checked makes a rejection temporary", ctx do
      ctx = %{ctx | resolver: down(ctx, "lists.example.org")}
      raw = sealed(ctx)
      trusted = [trusted_arc_sealers: ["lists.example.org"]]
      deferred = {:auth_deferred, :dmarc}

      capture_log(fn ->
        assert {:halt, ^deferred, _} = run(raw, %{arc: chain(raw, ctx)}, ctx, trusted)
        assert {:halt, ^deferred, _} = run(raw, %{}, ctx, trusted)
        assert {:halt, {:auth_rejected, _, _}, _} = run(raw, %{}, ctx, [])

        # What DMARC itself found is still a failure, and only :on_fail acts on it.
        opts = trusted ++ [on_fail: :pass_through, on_temperror: :tempfail]
        assert {:ok, meta, _} = run(raw, %{}, ctx, opts)
        assert [%{method: :dmarc, result: :fail}] = meta.auth_results
      end)
    end

    test "a waiver outweighs a DNS failure of DMARC's own", ctx do
      dkim = %{method: :dkim, result: :temperror, properties: [{"header.d", "bank.example"}]}

      capture_log(fn ->
        assert {:ok, %{dmarc_override: %Set{}}, _} =
                 run(sealed(ctx), %{auth_results: [dkim]}, ctx,
                   trusted_arc_sealers: ["lists.example.org"]
                 )
      end)
    end

    test "a failed chain is no reason to waive", ctx do
      raw = ctx |> sealed() |> String.replace("Hello.", "Changed.")

      assert {:halt, _, _} =
               run(raw, %{arc: chain(raw, ctx)}, ctx, trusted_arc_sealers: ["lists.example.org"])
    end
  end

  describe "SpamFilters.DMARC" do
    alias FeatherAdapters.SpamFilters.DMARC

    defp classify(raw, meta, ctx, opts) do
      state =
        DMARC.init_filter(
          [
            resolver: ctx.resolver,
            lookup: fn "bank.example", _ -> {:ok, "v=DMARC1; p=reject"} end
          ] ++ opts
        )

      {verdict, _} = DMARC.classify_data(raw, meta, state)
      verdict
    end

    test "spam without a trusted sealer", ctx do
      assert {:spam, 10.0, [:dmarc_fail, :p_reject]} = classify(sealed(ctx), %{}, ctx, [])
    end

    test "deferred when the chain could not be checked", ctx do
      ctx = %{ctx | resolver: down(ctx, "lists.example.org")}
      opts = [trusted_arc_sealers: ["lists.example.org"]]

      assert {:defer, 10.0, [:dmarc_temperror, :p_reject]} =
               classify(sealed(ctx), %{}, ctx, opts)

      assert {:spam, 10.0, _} = classify(sealed(ctx), %{}, ctx, [])
    end

    test "ham tagged :arc_override with one, from meta[:arc] or its own check", ctx do
      raw = sealed(ctx)
      opts = [trusted_arc_sealers: ["lists.example.org"]]

      assert {:ham, 0.0, [:dmarc_fail, :arc_override]} =
               classify(raw, %{arc: chain(raw, ctx)}, ctx, opts)

      assert {:ham, 0.0, [:dmarc_fail, :arc_override]} = classify(raw, %{}, ctx, opts)
    end
  end
end
