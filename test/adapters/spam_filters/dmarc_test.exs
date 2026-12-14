defmodule FeatherAdapters.SpamFilters.DMARCTest do
  use ExUnit.Case, async: true

  alias FeatherAdapters.SpamFilters.DMARC
  alias FeatherAdapters.SpamFilters.SPF

  describe "parse_record/1" do
    test "minimal record" do
      assert %{p: :reject, aspf: :relaxed, adkim: :relaxed, pct: 100} =
               DMARC.parse_record("v=DMARC1; p=reject")
    end

    test "strict alignment + pct" do
      assert %{p: :quarantine, aspf: :strict, adkim: :strict, pct: 10} =
               DMARC.parse_record("v=DMARC1; p=quarantine; aspf=s; adkim=s; pct=10")
    end

    test "unknown policy falls back to :none" do
      assert %{p: :none} = DMARC.parse_record("v=DMARC1; p=garbage")
    end
  end

  describe "spf_alignment/3" do
    test "pass + identical envelope/from domains → aligned (any mode)" do
      meta = %{
        from: "user@example.com",
        spam: %{SPF => %{verdict: :ham, score: -1.0, tags: [:pass]}}
      }

      assert DMARC.spf_alignment(meta, "example.com", :strict) == :pass
      assert DMARC.spf_alignment(meta, "example.com", :relaxed) == :pass
    end

    test "pass + subdomain envelope → aligned only in :relaxed" do
      meta = %{
        from: "user@mail.example.com",
        spam: %{SPF => %{verdict: :ham, score: -1.0, tags: [:pass]}}
      }

      assert DMARC.spf_alignment(meta, "example.com", :strict) == :fail
      assert DMARC.spf_alignment(meta, "example.com", :relaxed) == :pass
    end

    test "no pass tag → not aligned" do
      meta = %{
        from: "user@example.com",
        spam: %{SPF => %{verdict: :spam, score: 10.0, tags: [:fail]}}
      }

      assert DMARC.spf_alignment(meta, "example.com", :relaxed) == :fail
    end

    test "no SPF entry at all → not aligned" do
      assert DMARC.spf_alignment(%{}, "example.com", :relaxed) == :fail
    end
  end

  describe "DKIM alignment (classify_data/3)" do
    setup do
      {:ok, bank} = Feather.DKIM.Key.ed25519_private(:crypto.strong_rand_bytes(32))
      {:ok, evil} = Feather.DKIM.Key.ed25519_private(:crypto.strong_rand_bytes(32))

      records = %{
        "sel._domainkey.bank.example" => [Feather.DKIM.Key.record(bank)],
        "sel._domainkey.mail.bank.example" => [Feather.DKIM.Key.record(bank)],
        "sel._domainkey.evil.example" => [Feather.DKIM.Key.record(evil)]
      }

      resolver = fn name ->
        case Map.fetch(records, name) do
          {:ok, txt} -> {:ok, txt}
          :error -> {:error, :no_key}
        end
      end

      %{bank: bank, evil: evil, resolver: resolver}
    end

    defp message(from),
      do: "From: #{from}\r\nTo: you@example.org\r\nSubject: Pay now\r\n\r\nPay.\r\n"

    defp sign(raw, key, domain) do
      {:ok, signed} = Feather.DKIM.sign(raw, domain: domain, selector: "sel", private_key: key)
      signed
    end

    defp classify(raw, resolver, record, meta \\ %{}) do
      state =
        DMARC.init_filter(
          resolver: resolver,
          lookup: fn "bank.example", _timeout -> {:ok, record} end
        )

      {verdict, _} = DMARC.classify_data(raw, meta, state)
      verdict
    end

    test "a valid signature by another domain does not align (the bypass)", ctx do
      forged = "Bank <ceo@bank.example>" |> message() |> sign(ctx.evil, "evil.example")

      assert [%{result: :pass}] = Feather.DKIM.verify(forged, resolver: ctx.resolver)

      # SpamFilters.DKIM ran first and saw a valid signature; that used
      # to count as aligned with any From domain.
      dkim_passed = %{
        spam: %{
          FeatherAdapters.SpamFilters.DKIM => %{verdict: :ham, score: -1.0, tags: [:dkim_pass]}
        }
      }

      assert {:spam, 10.0, [:dmarc_fail, :p_reject]} =
               classify(forged, ctx.resolver, "v=DMARC1; p=reject", dkim_passed)
    end

    test "a signature by the From domain aligns", ctx do
      signed = "ceo@bank.example" |> message() |> sign(ctx.bank, "bank.example")

      assert {:ham, +0.0, [:dmarc_pass]} = classify(signed, ctx.resolver, "v=DMARC1; p=reject")
    end

    test "a subdomain signature aligns only under relaxed adkim", ctx do
      signed = "ceo@bank.example" |> message() |> sign(ctx.bank, "mail.bank.example")

      assert {:ham, +0.0, [:dmarc_pass]} = classify(signed, ctx.resolver, "v=DMARC1; p=reject")

      assert {:spam, _, [:dmarc_fail, :p_reject]} =
               classify(signed, ctx.resolver, "v=DMARC1; p=reject; adkim=s")
    end

    test "a broken From-domain signature does not align", ctx do
      broken =
        "ceo@bank.example"
        |> message()
        |> sign(ctx.bank, "bank.example")
        |> String.replace("Pay.", "Pay more.")

      assert {:spam, _, _} = classify(broken, ctx.resolver, "v=DMARC1; p=reject")
    end

    test "an aligned SPF pass skips DKIM verification", ctx do
      meta = %{
        from: "bounce@bank.example",
        spam: %{SPF => %{verdict: :ham, score: -1.0, tags: [:pass]}}
      }

      state =
        DMARC.init_filter(
          resolver: fn _ -> flunk("DKIM verified although SPF aligned") end,
          lookup: fn _, _ -> {:ok, "v=DMARC1; p=reject"} end
        )

      raw = "ceo@bank.example" |> message() |> sign(ctx.evil, "evil.example")
      assert {{:ham, +0.0, [:dmarc_pass]}, _} = DMARC.classify_data(raw, meta, state)
    end

    test "a DNS failure for an aligned signature's key defers instead of failing", ctx do
      signed = "ceo@bank.example" |> message() |> sign(ctx.bank, "bank.example")
      down = fn _ -> {:error, :temperror} end

      assert {:defer, 10.0, [:dmarc_temperror, :p_reject]} =
               classify(signed, down, "v=DMARC1; p=reject")

      assert {:defer, 6.0, [:dmarc_temperror, :p_quarantine]} =
               classify(signed, down, "v=DMARC1; p=quarantine")

      # Nothing would have been rejected.
      assert {:ham, _, [:dmarc_fail, :p_none]} = classify(signed, down, "v=DMARC1; p=none")

      assert {:ham, _, [_, _, :pct_skipped]} =
               classify(signed, down, "v=DMARC1; p=reject; pct=0")
    end

    test "a passing aligned signature outweighs a DNS failure for another", ctx do
      signed =
        "ceo@bank.example"
        |> message()
        |> sign(ctx.bank, "mail.bank.example")
        |> sign(ctx.bank, "bank.example")

      for down <- ["bank.example", "mail.bank.example"] do
        resolver = fn name ->
          if name == "sel._domainkey." <> down,
            do: {:error, :temperror},
            else: ctx.resolver.(name)
        end

        assert {:ham, +0.0, [:dmarc_pass]} = classify(signed, resolver, "v=DMARC1; p=reject")
      end
    end

    test "signatures that cannot align are not looked up, and do not defer", ctx do
      resolver = fn
        "sel._domainkey.evil.example" -> flunk("looked up a key that cannot matter")
        name -> ctx.resolver.(name)
      end

      forged = "ceo@bank.example" |> message() |> sign(ctx.evil, "evil.example")
      assert {:spam, 10.0, _} = classify(forged, resolver, "v=DMARC1; p=reject")

      # Nor do they crowd out one that does (10 are checked at most).
      signed = "ceo@bank.example" |> message() |> sign(ctx.bank, "bank.example")
      buried = Enum.reduce(1..12, signed, fn _, raw -> sign(raw, ctx.evil, "evil.example") end)
      assert {:ham, +0.0, [:dmarc_pass]} = classify(buried, resolver, "v=DMARC1; p=reject")
    end

    test "a temporary SPF error for an aligned domain defers", ctx do
      unsigned = message("ceo@bank.example")
      spf = fn from -> %{from: from, spam: %{SPF => %{verdict: :defer, score: 0.0, tags: []}}} end
      run = &classify(&1, ctx.resolver, "v=DMARC1; p=reject", spf.(&2))

      assert {:defer, 10.0, [:dmarc_temperror, :p_reject]} =
               run.(unsigned, "x@mail.bank.example")

      # Another domain's SPF could not have helped.
      assert {:spam, 10.0, _} = run.(unsigned, "x@evil.example")

      signed = sign(unsigned, ctx.bank, "bank.example")
      assert {:ham, +0.0, [:dmarc_pass]} = run.(signed, "x@bank.example")
    end

    test "SPF's temporary error reaches DMARC through the pipeline", ctx do
      spf = SPF.init_session(spfquery_path: "/nonexistent/spfquery")
      meta = %{ip: {192, 0, 2, 1}, from: "x@bank.example"}
      {:ok, meta, _} = SPF.mail("x@bank.example", meta, spf)

      assert {:defer, _, _} =
               "ceo@bank.example"
               |> message()
               |> classify(ctx.resolver, "v=DMARC1; p=reject", meta)
    end

    test "end to end: a 451, whatever :on_defer says", ctx do
      signed = "ceo@bank.example" |> message() |> sign(ctx.bank, "bank.example")

      state =
        DMARC.init_session(
          on_defer: :pass,
          resolver: fn _ -> {:error, :temperror} end,
          lookup: fn _, _ -> {:ok, "v=DMARC1; p=reject"} end
        )

      assert {:halt, reason, _} = DMARC.data(signed, %{}, state)
      assert DMARC.format_reason(reason) =~ ~r/\A451 /
    end
  end
end
