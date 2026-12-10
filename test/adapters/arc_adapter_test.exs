Code.require_file("../support/arc_sealer.exs", __DIR__)

defmodule FeatherAdapters.AuthResults.ARCTest do
  use ExUnit.Case, async: true

  alias Feather.Test.ARCSealer, as: Sealer
  alias Feather.DKIM.Key
  alias FeatherAdapters.AuthResults.ARC
  alias FeatherAdapters.Transformers.AuthenticationResults

  @message "From: alice@example.com\r\nTo: list@lists.example.org\r\nSubject: hi\r\n\r\nbody\r\n"

  setup_all do
    {:ok, key} = Key.ed25519_private(:crypto.strong_rand_bytes(32))

    resolver = fn
      "arc._domainkey.lists.example.org" -> {:ok, [Key.record(key)]}
      _ -> {:error, :no_key}
    end

    %{key: key, resolver: resolver}
  end

  defp run(raw, ctx, meta \\ %{ip: {192, 0, 2, 1}}) do
    state = ARC.init_session(resolver: ctx.resolver)
    ARC.data(raw, meta, state)
  end

  test "records arc=pass with oldest-pass and remote-ip, and the chain on meta[:arc]", ctx do
    sealed = Sealer.seal(@message, ctx.key, "lists.example.org")
    assert {:ok, meta, _} = run(sealed, ctx)

    assert [%{method: :arc, result: :pass, properties: props}] = meta.auth_results
    assert props == [{"header.oldest-pass", "0"}, {"smtp.remote-ip", "192.0.2.1"}]

    assert %Feather.ARC.Result{result: :pass, sets: [%{seal_domain: "lists.example.org"}]} =
             meta.arc
  end

  test "records arc=none for a message without a chain", ctx do
    assert {:ok, meta, _} = run(@message, ctx)
    assert [%{method: :arc, result: :none, properties: []}] = meta.auth_results
  end

  test "records arc=fail with a reason, and never rejects", ctx do
    tampered =
      @message |> Sealer.seal(ctx.key, "lists.example.org") |> String.replace("body", "changed")

    assert {:ok, meta, _} = run(tampered, ctx)
    assert [%{result: :fail, properties: props}] = meta.auth_results
    assert {"reason", "message signature body hash mismatch"} in props
  end

  test "renders in Authentication-Results", ctx do
    sealed = Sealer.seal(@message, ctx.key, "lists.example.org")
    {:ok, meta, _} = run(sealed, ctx)

    {out, _} = AuthenticationResults.transform_data(@message, meta, nil, authserv_id: "mx.test")
    assert out =~ "arc=pass header.oldest-pass=0 smtp.remote-ip=192.0.2.1"

    # ":" is not allowed outside quotes (RFC 8601 §2.2).
    v6 = [%{method: :arc, result: :pass, properties: [{"smtp.remote-ip", "2001:db8::1"}]}]

    {out, _} =
      AuthenticationResults.transform_data(@message, %{auth_results: v6}, nil,
        authserv_id: "mx.test"
      )

    assert out =~ ~s(smtp.remote-ip="2001:db8::1")
  end
end
