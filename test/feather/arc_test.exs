Code.require_file("../support/arc_sealer.exs", __DIR__)

defmodule Feather.ARCTest do
  use ExUnit.Case, async: true

  alias Feather.ARC
  alias Feather.ARC.{Result, Set}
  alias Feather.Test.ARCSealer, as: Sealer
  alias Feather.DKIM.{Canonicalization, Crypto, Key, Message}

  @message "From: Alice <alice@example.com>\r\n" <>
             "To: list@lists.example.org\r\n" <>
             "Subject: Meeting notes\r\n" <>
             "Date: Wed, 09 Dec 2026 10:00:00 +0000\r\n" <>
             "Message-ID: <1@example.com>\r\n" <>
             "\r\n" <>
             "Notes attached.\r\n"

  setup_all do
    {:ok, list} = Key.ed25519_private(:crypto.strong_rand_bytes(32))
    {:ok, fwd} = Key.ed25519_private(:crypto.strong_rand_bytes(32))
    rsa = {:rsa, :public_key.generate_key({:rsa, 2048, 65_537})}

    records = %{
      "arc._domainkey.lists.example.org" => [Key.record(list)],
      "arc._domainkey.forwarder.example.net" => [Key.record(fwd)],
      "arc._domainkey.rsa.example.com" => [Key.record(rsa)]
    }

    resolver = fn name ->
      case Map.fetch(records, name) do
        {:ok, txt} -> {:ok, txt}
        :error -> {:error, :no_key}
      end
    end

    %{list: list, fwd: fwd, rsa: rsa, resolver: resolver}
  end

  defp verify(raw, ctx), do: ARC.verify(raw, resolver: ctx.resolver)

  test "the key lookups are bounded by :timeout, and oldest-pass comes last" do
    {:ok, key} = Key.ed25519_private(:crypto.strong_rand_bytes(32))
    parent = self()

    # Six sets, each under its own domain.
    raw =
      Enum.reduce(1..6, @message, fn n, m ->
        Sealer.seal(m, key, "d#{n}.example", ar: "d#{n}.example; spf=pass")
      end)

    resolver = fn name ->
      send(parent, {:query, name})
      {:ok, [Key.record(key)]}
    end

    # The oldest seal is broken: its key differs.
    broken = fn
      "arc._domainkey.d6.example" = name -> resolver.(name)
      name -> send(parent, {:query, name}) && {:error, :no_key}
    end

    assert %{result: :pass, oldest_pass: 0} = ARC.verify(raw, resolver: resolver)

    flush = fn flush, n ->
      receive do
        {:query, _} -> flush.(flush, n + 1)
      after
        0 -> n
      end
    end

    flush.(flush, 0)

    assert %{result: :fail, reason: {:seal_invalid, 5, :no_key}} =
             ARC.verify(raw, resolver: broken)

    # The newest AMS, the newest seal, and the seal that failed.
    assert flush.(flush, 0) == 3

    slow = fn name -> Process.sleep(50) && resolver.(name) end
    {micros, result} = :timer.tc(fn -> ARC.verify(raw, resolver: slow, timeout: 120) end)
    assert %{result: :fail} = result
    assert micros < 400_000
  end

  test "hashing doesn't use up :timeout, and the body is hashed once per canonicalization" do
    {:ok, key} = Key.ed25519_private(:crypto.strong_rand_bytes(32))
    big = @message <> String.duplicate("a \t b  c\r\n", 200_000)
    raw = Enum.reduce(1..6, big, fn n, m -> Sealer.seal(m, key, "d#{n}.example") end)

    # Lookups are instant; canonicalizing the body takes longer than 5 ms.
    resolver = fn _name -> {:ok, [Key.record(key)]} end
    assert %{result: :pass, oldest_pass: 0} = ARC.verify(raw, resolver: resolver, timeout: 5)
  end

  test "oldest-pass examines at most ten sets below the newest" do
    {:ok, key} = Key.ed25519_private(:crypto.strong_rand_bytes(32))
    raw = Enum.reduce(1..13, @message, fn n, m -> Sealer.seal(m, key, "d#{n}.example") end)
    calls = :counters.new(1, [])

    resolver = fn _name ->
      :counters.add(calls, 1, 1)
      {:ok, [Key.record(key)]}
    end

    # Sets 12 down to 3 validate; 2 and 1 aren't looked at, so how far back
    # the message is unchanged isn't known (3 would say that AMS 2 failed).
    assert %{result: :pass, oldest_pass: nil} = ARC.verify(raw, resolver: resolver)
    # The newest AMS, 13 seals, 10 older AMSes.
    assert :counters.get(calls, 1) == 24

    short = Enum.reduce(1..11, @message, fn n, m -> Sealer.seal(m, key, "d#{n}.example") end)
    assert %{result: :pass, oldest_pass: 0} = ARC.verify(short, resolver: resolver)
  end

  test "an absurd i= is no reason to raise" do
    for i <- ["+1", "-1", "100", "1 2", "1\r\n 2"] do
      raw = "ARC-Seal: i=#{i}; cv=none\r\n" <> @message
      assert %{result: :fail, reason: :bad_instance} = ARC.verify(raw), inspect(i)
    end

    # Too long to be read at all.
    raw = "ARC-Seal: i=#{String.duplicate("9", 2_100_000)}; cv=none\r\n" <> @message
    assert %{result: :fail, reason: :malformed_chain} = ARC.verify(raw)
  end

  describe "the size of the chain's fields" do
    defp refused_unread(raw) do
      {micros, result} =
        :timer.tc(fn -> ARC.verify(raw, resolver: fn _ -> flunk("a key was looked up") end) end)

      # Parsing them took seconds.
      assert micros < 500_000
      result
    end

    test "an AAR, AMS or seal over 8 KB fails the chain unread", %{list: key} do
      folded = Enum.map_join(1..200_000, "\r\n ", fn _ -> "x" end)
      names = List.duplicate("", 100_000)
      tags = Enum.map_join(1..50_000, "", &" t#{&1}=v;")

      for opts <- [[ar: "mx.example; spf=pass " <> folded], [headers: names], [seal_extra: tags]] do
        raw = Sealer.seal(@message, key, "d.example", opts)
        assert %{result: :fail, reason: :malformed_chain} = refused_unread(raw)
      end

      # One just under the limit is read as before.
      raw =
        Sealer.seal(@message, key, "d.example",
          ar: "mx.example; spf=pass " <> String.duplicate("x", 7_000)
        )

      assert %{result: :pass} = ARC.verify(raw, resolver: fn _ -> {:ok, [Key.record(key)]} end)
    end

    test "more than 50 fields of one kind fail the chain unread" do
      ams = Enum.map_join(1..51, "", &"ARC-Message-Signature: i=#{&1}; a=rsa-sha256; b=x\r\n")
      assert %{result: :fail, reason: :too_many_sets} = refused_unread(ams <> @message)
    end
  end

  # Two hops: a mailing list, then a forwarder.
  defp two_hops(ctx, raw \\ @message) do
    raw
    |> Sealer.seal(ctx.list, "lists.example.org")
    |> Sealer.seal(ctx.fwd, "forwarder.example.net")
  end

  describe "chain status" do
    test "none without ARC header fields", ctx do
      assert %Result{result: :none, sets: []} = verify(@message, ctx)
    end

    test "a one-set chain passes", ctx do
      sealed = Sealer.seal(@message, ctx.list, "lists.example.org")

      assert %Result{result: :pass, instance: 1, oldest_pass: 0, sets: [set]} =
               verify(sealed, ctx)

      assert %Set{
               instance: 1,
               cv: :none,
               seal_domain: "lists.example.org",
               ams_domain: "lists.example.org"
             } =
               set

      assert set.authentication_results ==
               "mx.lists.example.org; spf=pass smtp.mailfrom=example.com"
    end

    test "a two-set chain passes, with RSA and Ed25519 mixed", ctx do
      sealed =
        @message
        |> Sealer.seal(ctx.rsa, "rsa.example.com")
        |> Sealer.seal(ctx.fwd, "forwarder.example.net")

      assert %Result{result: :pass, instance: 2, sets: [%Set{cv: :none}, %Set{cv: :pass}]} =
               verify(sealed, ctx)
    end

    test "survives bare-LF line endings", ctx do
      sealed = ctx |> two_hops() |> String.replace("\r\n", "\n")
      assert %Result{result: :pass} = verify(sealed, ctx)
    end
  end

  describe "signature checks" do
    test "a body changed after the last set fails the newest AMS", ctx do
      tampered = ctx |> two_hops() |> String.replace("Notes attached.", "Wire the money.")

      assert %Result{result: :fail, reason: {:ams_invalid, :body_hash_mismatch}} =
               verify(tampered, ctx)
    end

    test "a change between hops lowers oldest-pass but the chain still passes", ctx do
      # The list sealed, then the forwarder changed the subject and sealed:
      # set 1's AMS no longer verifies, the newest one does.
      sealed =
        @message
        |> Sealer.seal(ctx.list, "lists.example.org")
        |> String.replace("Subject: Meeting notes", "Subject: [fwd] Meeting notes")
        |> Sealer.seal(ctx.fwd, "forwarder.example.net")

      assert %Result{result: :pass, oldest_pass: 2} = verify(sealed, ctx)
    end

    test "an altered earlier AAR breaks the seals", ctx do
      tampered = ctx |> two_hops() |> String.replace("i=1; mx.lists", "i=1; dkim=pass mx.lists")

      assert %Result{result: :fail, reason: {:seal_invalid, 2, :bad_signature}} =
               verify(tampered, ctx)
    end

    test "a missing key fails the chain", ctx do
      sealed = Sealer.seal(@message, ctx.list, "unknown.example")
      assert %Result{result: :fail, reason: {:ams_invalid, :no_key}} = verify(sealed, ctx)
    end

    test "DNS failures are permanent (RFC 8617 §5.2.1)", ctx do
      sealed = Sealer.seal(@message, ctx.list, "lists.example.org")

      assert %Result{result: :fail, reason: {:ams_invalid, :temperror}} =
               ARC.verify(sealed, resolver: fn _ -> {:error, :temperror} end)
    end
  end

  describe "structure (RFC 8617 §5.2 steps 1–3)" do
    test "the newest seal saying cv=fail fails the chain", ctx do
      sealed =
        @message
        |> Sealer.seal(ctx.list, "lists.example.org")
        |> Sealer.seal(ctx.fwd, "forwarder.example.net", cv: "fail")

      assert %Result{result: :fail, reason: :chain_marked_failed} = verify(sealed, ctx)
    end

    test "cv must be none on set 1 and pass after", ctx do
      first_pass = Sealer.seal(@message, ctx.list, "lists.example.org", cv: "pass")
      assert %Result{result: :fail, reason: :bad_cv} = verify(first_pass, ctx)

      second_none =
        @message
        |> Sealer.seal(ctx.list, "lists.example.org")
        |> Sealer.seal(ctx.fwd, "forwarder.example.net", cv: "none")

      assert %Result{result: :fail, reason: :bad_cv} = verify(second_none, ctx)
    end

    test "a gap in the instances fails", ctx do
      gap = Sealer.seal(@message, ctx.list, "lists.example.org", instance: 2, cv: "pass")
      assert %Result{result: :fail, reason: :malformed_chain} = verify(gap, ctx)
    end

    test "a missing field fails", ctx do
      sealed = Sealer.seal(@message, ctx.list, "lists.example.org")
      no_aar = Regex.replace(~r/ARC-Authentication-Results:[^\r]*\r\n/, sealed, "")

      assert %Result{result: :fail, reason: :malformed_chain} = verify(no_aar, ctx)
    end

    test "a duplicated field fails", ctx do
      sealed = Sealer.seal(@message, ctx.list, "lists.example.org")
      [aar] = Regex.run(~r/ARC-Authentication-Results:[^\r]*\r\n/, sealed)

      assert %Result{result: :fail, reason: :malformed_chain} = verify(aar <> sealed, ctx)
    end

    test "an unreadable instance fails", ctx do
      sealed = Sealer.seal(@message, ctx.list, "lists.example.org")

      bad =
        String.replace(
          sealed,
          "ARC-Authentication-Results: i=1;",
          "ARC-Authentication-Results: i=one;"
        )

      assert %Result{result: :fail, reason: :bad_instance} = verify(bad, ctx)
    end

    test "more than 50 sets fails without checking signatures", ctx do
      many =
        Enum.reduce(1..51, @message, fn i, acc ->
          "ARC-Seal: i=#{i}; a=rsa-sha256; cv=pass; d=x.example; s=s; b=AAAA\r\n" <>
            "ARC-Message-Signature: i=#{i}; a=rsa-sha256; d=x.example; s=s; h=from; bh=AAAA; b=AAAA\r\n" <>
            "ARC-Authentication-Results: i=#{i}; x.example; none\r\n" <> acc
        end)

      assert %Result{result: :fail, reason: :too_many_sets} =
               ARC.verify(many, resolver: fn _ -> flunk("queried") end)
    end

    test "an h= tag in a seal fails (RFC 8617 §4.1.3)", ctx do
      sealed = Sealer.seal(@message, ctx.list, "lists.example.org", seal_extra: " h=from;")

      assert %Result{result: :fail, reason: {:malformed_seal, :h_tag_in_seal}} =
               verify(sealed, ctx)
    end

    test "an AMS covering an ARC-Seal fails", ctx do
      sealed =
        @message
        |> Sealer.seal(ctx.list, "lists.example.org")
        |> Sealer.seal(ctx.fwd, "forwarder.example.net", headers: ~w(from subject arc-seal))

      assert %Result{result: :fail, reason: {:malformed_ams, :signs_arc_seal}} =
               verify(sealed, ctx)
    end

    test "an AMS covering an earlier AAR or AMS is checked as given", ctx do
      # Sealers must not do this (RFC 8617 §4.1.2), but the signature is
      # still valid; draft-era sealers signed arc-authentication-results.
      sealed =
        @message
        |> Sealer.seal(ctx.list, "lists.example.org")
        |> Sealer.seal(ctx.fwd, "forwarder.example.net",
          headers: ~w(from subject arc-authentication-results arc-message-signature)
        )

      assert %Result{result: :pass} = verify(sealed, ctx)
    end

    test "a stray semicolon between tags fails (RFC 6376 §3.2)", ctx do
      sealed = Sealer.seal(@message, ctx.list, "lists.example.org", seal_extra: ";")
      assert %Result{result: :fail, reason: :bad_instance} = verify(sealed, ctx)
    end
  end

  describe "sets carry what a sealer needs" do
    test "exact field texts are kept", ctx do
      sealed = two_hops(ctx)
      %Result{sets: [first, _]} = verify(sealed, ctx)

      message = Message.parse(sealed)
      assert first.aar_field in Message.fields(message, "arc-authentication-results")
      assert first.seal_field in Message.fields(message, "arc-seal")
    end

    test "the test sealer's seal data matches the RFC 8617 §5.1.1 order", ctx do
      # Sanity check of the helper itself against a hand-built input.
      sealed = Sealer.seal(@message, ctx.list, "lists.example.org")
      message = Message.parse(sealed)
      [aar] = Message.fields(message, "arc-authentication-results")
      [ams] = Message.fields(message, "arc-message-signature")
      [as] = Message.fields(message, "arc-seal")

      data =
        Canonicalization.header(:relaxed, aar) <>
          Canonicalization.header(:relaxed, ams) <> Canonicalization.signature_field(:relaxed, as)

      [_, b] = Regex.run(~r/b=([^;]+)\z/, Message.strip_crlf(as))
      {:ok, %Key{key: pub}} = Key.fetch("lists.example.org", "arc", resolver: ctx.resolver)

      assert Crypto.verify(
               :ed25519_sha256,
               data,
               Base.decode64!(String.replace(b, ~r/\s/, "")),
               pub
             )
    end
  end
end
