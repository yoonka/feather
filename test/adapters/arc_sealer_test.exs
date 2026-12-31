Code.require_file("../support/arc_sealer.exs", __DIR__)

defmodule FeatherAdapters.Transformers.ARCSealerTest do
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog

  alias Feather.ARC
  alias Feather.DKIM.{Key, Message}
  alias Feather.Test.ARCSealer, as: TestSealer
  alias FeatherAdapters.Transformers.ARCSealer

  @message "From: alice@example.com\r\nTo: bob@example.org\r\nSubject: hi\r\n\r\nbody\r\n"

  setup_all do
    rsa = :public_key.generate_key({:rsa, 2048, 65_537})
    dir = Path.join(System.tmp_dir!(), "arc_sealer_test_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    path = Path.join(dir, "arc.pem")
    File.write!(path, :public_key.pem_encode([:public_key.pem_entry_encode(:RSAPrivateKey, rsa)]))
    on_exit(fn -> File.rm_rf!(dir) end)

    {:ok, list} = Key.ed25519_private(:crypto.strong_rand_bytes(32))

    records = %{
      "arc._domainkey.feather.example" => [Key.record({:rsa, rsa})],
      "arc._domainkey.lists.example.org" => [Key.record(list)]
    }

    resolver = fn name ->
      case Map.fetch(records, name) do
        {:ok, txt} -> {:ok, txt}
        :error -> {:error, :no_key}
      end
    end

    %{path: path, list: list, resolver: resolver}
  end

  defp opts(ctx, extra \\ []) do
    extra ++
      [
        authserv_id: "mx.feather.example",
        domain: "feather.example",
        selector: "arc",
        private_key: ctx.path,
        resolver: ctx.resolver
      ]
  end

  defp aar(raw),
    do: raw |> Message.parse() |> Message.fields("arc-authentication-results") |> hd()

  test "seals with the results recorded on arrival", ctx do
    chained = TestSealer.seal(@message, ctx.list, "lists.example.org")
    chain = ARC.verify(chained, resolver: ctx.resolver)

    meta = %{
      arc: chain,
      auth_results: [
        %{method: :spf, result: :pass, properties: [{"smtp.mailfrom", "alice@example.com"}]},
        %{method: :arc, result: :pass, properties: [{"header.oldest-pass", "0"}]}
      ]
    }

    {sealed, ^meta} = ARCSealer.transform_data(chained, meta, nil, opts(ctx))

    assert aar(sealed) ==
             "ARC-Authentication-Results: i=2; mx.feather.example;\r\n" <>
               "\tspf=pass smtp.mailfrom=alice@example.com;\r\n\tarc=pass header.oldest-pass=0\r\n"

    assert %ARC.Result{result: :pass, instance: 2} = ARC.verify(sealed, resolver: ctx.resolver)
  end

  test "validates the chain itself when AuthResults.ARC did not run", ctx do
    meta = %{auth_results: [%{method: :spf, result: :pass, properties: []}], ip: {192, 0, 2, 1}}

    {sealed, _} = ARCSealer.transform_data(@message, meta, nil, opts(ctx))

    assert aar(sealed) =~ "spf=pass;\r\n\tarc=none\r\n"
    assert %ARC.Result{result: :pass, instance: 1} = ARC.verify(sealed, resolver: ctx.resolver)
  end

  test "a valid chain broken by a transformer is not called broken", ctx do
    chained = TestSealer.seal(@message, ctx.list, "lists.example.org")
    chain = ARC.verify(chained, resolver: ctx.resolver)
    changed = String.replace(chained, "Subject: hi", "Subject: [list] hi")

    log =
      capture_log(fn ->
        assert {^changed, _} = ARCSealer.transform_data(changed, %{}, nil, opts(ctx))
      end)

    assert log =~ "AuthResults.ARC"

    # Checked on arrival, it is sealed as it was.
    {sealed, _} = ARCSealer.transform_data(changed, %{arc: chain}, nil, opts(ctx))

    assert %ARC.Result{result: :pass, instance: 2, oldest_pass: 2} =
             ARC.verify(sealed, resolver: ctx.resolver)
  end

  test "the AMS never signs ARC fields, and folds a long h=", ctx do
    many = String.duplicate("Cc: x@example.com\r\n", 300) <> @message
    {sealed, _} = ARCSealer.transform_data(many, %{}, nil, opts(ctx, oversign: ["arc-seal"]))

    assert %ARC.Result{result: :pass} = ARC.verify(sealed, resolver: ctx.resolver)
    assert sealed |> String.split("\r\n") |> Enum.all?(&(byte_size(&1) <= 998))
  end

  test "leaves a chain already marked failed alone", ctx do
    broken =
      @message
      |> TestSealer.seal(ctx.list, "lists.example.org", cv: "fail")

    log =
      capture_log(fn ->
        assert {^broken, %{}} = ARCSealer.transform_data(broken, %{}, nil, opts(ctx))
      end)

    assert log =~ "already marked failed"
  end

  test "sends the message unsealed when the key cannot be read", ctx do
    log =
      capture_log(fn ->
        assert {@message, %{}} =
                 ARCSealer.transform_data(
                   @message,
                   %{},
                   nil,
                   opts(ctx, private_key: "/nonexistent.pem")
                 )
      end)

    assert log =~ "ARC: not sealing with /nonexistent.pem"
  end
end
