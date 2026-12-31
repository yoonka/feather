Code.require_file("../support/arc_sealer.exs", __DIR__)

defmodule Feather.ARCSealTest do
  use ExUnit.Case, async: true

  alias Feather.ARC
  alias Feather.ARC.Result
  alias Feather.DKIM.{Canonicalization, Crypto, Key, Message}
  alias Feather.Test.ARCSealer, as: TestSealer

  @message "From: Alice <alice@example.com>\r\n" <>
             "To: list@lists.example.org\r\n" <>
             "Subject: Meeting notes\r\n" <>
             "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=x; h=from; bh=AA==; b=AA==\r\n" <>
             "Authentication-Results: mx.example.net; spf=pass\r\n" <>
             "\r\n" <>
             "Notes attached.\r\n"

  @ar "mx.feather.example;\r\n\tspf=pass smtp.mailfrom=example.com;\r\n\tdkim=pass header.d=example.com"

  setup_all do
    {:ok, ed} = Key.ed25519_private(:crypto.strong_rand_bytes(32))
    {:ok, list} = Key.ed25519_private(:crypto.strong_rand_bytes(32))
    rsa = {:rsa, :public_key.generate_key({:rsa, 2048, 65_537})}

    records = %{
      "arc._domainkey.feather.example" => [Key.record(ed)],
      "rsa._domainkey.feather.example" => [Key.record(rsa)],
      "arc._domainkey.lists.example.org" => [Key.record(list)]
    }

    resolver = fn name ->
      case Map.fetch(records, name) do
        {:ok, txt} -> {:ok, txt}
        :error -> {:error, :no_key}
      end
    end

    %{ed: ed, rsa: rsa, list: list, resolver: resolver}
  end

  defp seal(raw, ctx, opts \\ []) do
    ARC.seal(
      raw,
      opts ++
        [
          domain: "feather.example",
          selector: "arc",
          private_key: ctx.ed,
          authentication_results: @ar,
          resolver: ctx.resolver
        ]
    )
  end

  defp verify(raw, ctx), do: ARC.verify(raw, resolver: ctx.resolver)

  defp field(raw, name), do: raw |> Message.parse() |> Message.fields(name) |> hd()

  test "the first set: i=1, cv=none, and it validates", ctx do
    assert {:ok, sealed} = seal(@message, ctx)

    assert field(sealed, "arc-seal") =~ "cv=none"

    assert field(sealed, "arc-authentication-results") ==
             "ARC-Authentication-Results: i=1; #{@ar}\r\n"

    assert %Result{result: :pass, instance: 1, sets: [set]} = verify(sealed, ctx)
    assert set.authentication_results =~ "mx.feather.example; spf=pass"
  end

  test "continues a chain from an independent sealer, which can continue ours", ctx do
    {:ok, sealed} = @message |> TestSealer.seal(ctx.list, "lists.example.org") |> seal(ctx)

    assert field(sealed, "arc-seal") =~ "cv=pass"
    assert %Result{result: :pass, instance: 2} = verify(sealed, ctx)

    resealed = TestSealer.seal(sealed, ctx.list, "lists.example.org")
    assert %Result{result: :pass, instance: 3} = verify(resealed, ctx)
  end

  test "RSA keys and simple canonicalization", ctx do
    {:ok, sealed} =
      seal(@message, ctx,
        private_key: ctx.rsa,
        selector: "rsa",
        canonicalization: {:simple, :simple}
      )

    assert field(sealed, "arc-message-signature") =~ "a=rsa-sha256"
    assert %Result{result: :pass} = verify(sealed, ctx)
  end

  test "a broken chain is sealed cv=fail, and not continued after", ctx do
    broken =
      @message
      |> TestSealer.seal(ctx.list, "lists.example.org")
      |> String.replace("Notes attached.", "Changed.")

    assert {:ok, sealed} = seal(broken, ctx)
    assert field(sealed, "arc-seal") =~ "cv=fail"
    assert field(sealed, "arc-seal") =~ "i=2"

    # §5.1.2: the cv=fail seal covers only its own set.
    [as, ams, aar] =
      Enum.map(~w(arc-seal arc-message-signature arc-authentication-results), &field(sealed, &1))

    data =
      Canonicalization.header(:relaxed, aar) <>
        Canonicalization.header(:relaxed, ams) <> Canonicalization.signature_field(:relaxed, as)

    [_, b] = Regex.run(~r/;\s*b=([^;]+);/, as)
    {:ok, %Key{key: public}} = Key.fetch("feather.example", "arc", resolver: ctx.resolver)

    assert Crypto.verify(
             :ed25519_sha256,
             data,
             Base.decode64!(String.replace(b, ~r/\s/, "")),
             public
           )

    assert verify(sealed, ctx).reason == :chain_marked_failed
    assert seal(sealed, ctx) == {:error, :chain_failed}
  end

  test "uses the chain validated on arrival while it still matches", ctx do
    chained = TestSealer.seal(@message, ctx.list, "lists.example.org")
    chain = verify(chained, ctx)
    no_dns = fn _ -> flunk("the chain was validated again") end

    assert {:ok, sealed} = seal(chained, ctx, chain: chain, resolver: no_dns)
    assert field(sealed, "arc-seal") =~ "cv=pass"
  end

  test "validates again when the ARC fields changed since arrival", ctx do
    stale = %Result{result: :none}
    chained = TestSealer.seal(@message, ctx.list, "lists.example.org")

    assert {:ok, sealed} = seal(chained, ctx, chain: stale)
    assert field(sealed, "arc-seal") =~ "cv=pass"
    assert %Result{result: :pass, instance: 2} = verify(sealed, ctx)
  end

  test "the AMS covers DKIM-Signature, never Authentication-Results or ARC fields", ctx do
    {:ok, sealed} = seal(@message, ctx)
    assert field(sealed, "arc-message-signature") =~ ~r/h=[a-z:-]*dkim-signature/

    {:ok, sealed} =
      seal(@message, ctx, headers: ~w(from authentication-results arc-seal arc-message-signature))

    [_, h] = Regex.run(~r/;\s*h=([^;]+);/, field(sealed, "arc-message-signature"))
    assert h == "from:from"
  end

  test "refuses a 51st set without looking up keys", ctx do
    fifty =
      Enum.reduce(1..50, @message, fn i, acc ->
        "ARC-Seal: i=#{i}; a=rsa-sha256; cv=pass; d=x.example; s=s; b=AAAA\r\n" <> acc
      end)

    assert seal(fifty, ctx, resolver: fn _ -> flunk("queried") end) == {:error, :too_many_sets}
  end

  test "rejects a message without From, and an AAR that would inject headers", ctx do
    no_from = String.replace(@message, "From: Alice <alice@example.com>\r\n", "")
    assert seal(no_from, ctx) == {:error, :no_from}

    for bad <- ["mx; spf=pass\r\nX-Injected: yes", "mx; spf=pass\nX: y", "mx;\rspf=pass"] do
      assert seal(@message, ctx, authentication_results: bad) ==
               {:error, :bad_authentication_results}
    end
  end
end
