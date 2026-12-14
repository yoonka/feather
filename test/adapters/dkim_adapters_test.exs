defmodule FeatherAdapters.DKIMAdaptersTest do
  @moduledoc """
  The adapters built on `Feather.DKIM`: the verifier
  (`AuthResults.DKIM`), the spam filter (`SpamFilters.DKIM`), the
  signer (`Transformers.DKIMSigner`), and DMARC's use of per-signature
  results.
  """
  use ExUnit.Case, async: true

  alias Feather.DKIM.Key
  alias FeatherAdapters.AuthResults
  alias FeatherAdapters.SpamFilters
  alias FeatherAdapters.Transformers.{AuthenticationResults, DKIMSigner}

  @message "From: Alice <alice@example.com>\r\n" <>
             "To: bob@example.org\r\n" <>
             "Subject: Hello\r\n" <>
             "Message-ID: <1@example.com>\r\n" <>
             "\r\n" <>
             "Hi Bob.\r\n"

  setup_all do
    {:ok, key} = Key.ed25519_private(:crypto.strong_rand_bytes(32))
    {:ok, other} = Key.ed25519_private(:crypto.strong_rand_bytes(32))
    %{key: key, other: other}
  end

  defp sign(raw, key, domain \\ "example.com") do
    {:ok, signed} = Feather.DKIM.sign(raw, domain: domain, selector: "sel", private_key: key)
    signed
  end

  defp resolver(pairs) do
    records =
      Map.new(pairs, fn {domain, key} -> {"sel._domainkey.#{domain}", [Key.record(key)]} end)

    fn name ->
      case Map.fetch(records, name) do
        {:ok, txt} -> {:ok, txt}
        :error -> {:error, :no_key}
      end
    end
  end

  describe "AuthResults.DKIM" do
    defp run(raw, resolver, opts \\ []) do
      state = AuthResults.DKIM.init_session([resolver: resolver] ++ opts)
      AuthResults.DKIM.data(raw, %{}, state)
    end

    test "records a pass with d=, s= and b=", %{key: key} do
      signed = sign(@message, key)
      assert {:ok, meta, _} = run(signed, resolver([{"example.com", key}]))

      assert [%{method: :dkim, result: :pass, properties: props}] = meta.auth_results
      assert {"header.d", "example.com"} in props
      assert {"header.s", "sel"} in props
      assert [{"header.b", b}] = Enum.filter(props, &(elem(&1, 0) == "header.b"))
      assert byte_size(b) == 8
    end

    test "records dkim=none for an unsigned message" do
      assert {:ok, meta, _} = run(@message, fn _ -> flunk("queried") end)
      assert [%{method: :dkim, result: :none, properties: []}] = meta.auth_results
    end

    test "records one entry per signature, with a reason on failure", %{key: key, other: other} do
      # A list's signature (example.net) on top of the author's, which
      # the list broke by changing the body.
      tampered = @message |> sign(key) |> String.replace("Hi Bob.", "Hi Bob!")
      signed = sign(tampered, other, "example.net")

      resolver = resolver([{"example.com", key}, {"example.net", other}])
      assert {:ok, meta, _} = run(signed, resolver)

      assert [
               %{result: :pass, properties: [{"header.d", "example.net"} | _]},
               %{result: :fail, properties: props}
             ] = meta.auth_results

      assert {"reason", "body hash mismatch"} in props
    end

    test "on_fail: :reject rejects only when no signature passes", %{key: key} do
      broken = @message |> sign(key) |> String.replace("Hi Bob.", "Hi Bob!")

      assert {:halt, {:auth_rejected, :dkim, :fail}, _} =
               run(broken, resolver([{"example.com", key}]), on_fail: :reject)

      assert {:ok, _, _} =
               run(sign(@message, key), resolver([{"example.com", key}]), on_fail: :reject)
    end

    test "a missing key never rejects (RFC 6376 §6.1)", %{key: key} do
      assert {:ok, meta, _} = run(sign(@message, key), resolver([]), on_fail: :reject)
      assert [%{result: :permerror}] = meta.auth_results
    end

    test "DNS failure follows on_temperror", %{key: key} do
      assert {:halt, {:auth_deferred, :dkim}, _} =
               run(sign(@message, key), fn _ -> {:error, :temperror} end, on_temperror: :tempfail)
    end

    test "a DNS failure outranks a broken signature", %{key: key, other: other} do
      # The author's signature is broken, and the list's key unavailable.
      tampered = @message |> sign(key) |> String.replace("Hi Bob.", "Hi Bob!")
      signed = sign(tampered, other, "example.net")
      known = resolver([{"example.com", key}])
      resolver = fn name -> with {:error, :no_key} <- known.(name), do: {:error, :temperror} end

      assert {:halt, {:auth_deferred, :dkim}, _} =
               run(signed, resolver, on_fail: :reject, on_temperror: :tempfail)

      assert :defer = classify(signed, resolver)
    end

    test "a failure under a testing key does not reject", %{key: key} do
      broken = @message |> sign(key) |> String.replace("Hi Bob.", "Hi Bob!")
      testing = fn _ -> {:ok, [Key.record(key) <> "; t=y"]} end

      assert {:ok, meta, _} = run(broken, testing, on_fail: :reject)
      assert [%{result: :fail, properties: props}] = meta.auth_results
      assert {"reason", "body hash mismatch (testing key)"} in props
    end

    test "renders as an Authentication-Results header", %{key: key} do
      broken = @message |> sign(key) |> String.replace("Hi Bob.", "Hi Bob!")
      {:ok, meta, _} = run(broken, resolver([{"example.com", key}]))

      {out, _} = AuthenticationResults.transform_data(@message, meta, nil, authserv_id: "mx.test")

      assert out =~
               ~r/dkim=fail reason="body hash mismatch" header\.d=example\.com header\.s=sel header\.b="?[^"\s]{8}"?\r\n/
    end
  end

  describe "AuthResults.DMARC alignment" do
    defp entry(result, d), do: %{method: :dkim, result: result, properties: [{"header.d", d}]}

    test "any aligned passing signature aligns" do
      meta = %{
        auth_results: [
          entry(:pass, "lists.example.net"),
          entry(:fail, "x.com"),
          entry(:pass, "mail.example.com")
        ]
      }

      assert AuthResults.DMARC.dkim_alignment(meta, "example.com", :relaxed) == :pass
      assert AuthResults.DMARC.dkim_alignment(meta, "example.com", :strict) == :fail
    end

    test "a failing signature for the From domain does not align" do
      meta = %{auth_results: [entry(:pass, "example.net"), entry(:fail, "example.com")]}
      assert AuthResults.DMARC.dkim_alignment(meta, "example.com", :relaxed) == :fail
    end
  end

  describe "AuthResults.DMARC, when a lookup failed" do
    defp spf(result, from),
      do: %{method: :spf, result: result, properties: [{"smtp.mailfrom", from}]}

    defp dmarc(entries, opts, record \\ "v=DMARC1; p=reject") do
      state = AuthResults.DMARC.init_session([lookup: fn _, _ -> {:ok, record} end] ++ opts)
      raw = "From: ceo@example.com\r\n\r\nhi\r\n"
      AuthResults.DMARC.data(raw, %{auth_results: entries}, state)
    end

    @deferred {:auth_deferred, :dmarc}

    test "for an aligned DKIM key or SPF domain, a rejection is temporary" do
      for entries <- [
            [entry(:temperror, "mail.example.com"), entry(:fail, "example.com")],
            [spf(:temperror, "x@example.com"), entry(:pass, "evil.example")]
          ] do
        assert {:halt, @deferred, _} = dmarc(entries, on_fail: :reject)
        assert {:halt, @deferred, _} = dmarc(entries, on_temperror: :tempfail)

        assert {:ok, meta, _} = dmarc(entries, [])
        assert %{method: :dmarc, result: :temperror} = List.last(meta.auth_results)

        # Not under a policy that does not reject.
        opts = [on_fail: :reject, on_temperror: :reject]
        assert {:ok, _, _} = dmarc(entries, opts, "v=DMARC1; p=quarantine")
      end

      assert AuthResults.DMARC.format_reason(@deferred) =~ ~r/\A451 /
    end

    test "for one that does not align, it is for good" do
      entries = [spf(:temperror, "x@evil.example"), entry(:temperror, "evil.example")]
      assert {:halt, {:auth_rejected, :dmarc, :fail}, _} = dmarc(entries, on_fail: :reject)
    end

    test "any aligned pass outweighs it" do
      for entries <- [
            [spf(:pass, "x@example.com"), entry(:temperror, "example.com")],
            [spf(:temperror, "x@example.com"), entry(:pass, "example.com")]
          ] do
        assert {:ok, meta, _} = dmarc(entries, on_fail: :reject)
        assert %{method: :dmarc, result: :pass} = List.last(meta.auth_results)
      end
    end
  end

  describe "SpamFilters.DKIM" do
    defp classify(raw, resolver) do
      state = SpamFilters.DKIM.init_filter(resolver: resolver)
      {verdict, _} = SpamFilters.DKIM.classify_data(raw, %{}, state)
      verdict
    end

    test "verdicts", %{key: key} do
      ok = resolver([{"example.com", key}])
      signed = sign(@message, key)
      broken = String.replace(signed, "Hi Bob.", "Hi Bob!")

      assert {:ham, -1.0, [:dkim_pass]} = classify(signed, ok)
      assert {:spam, 6.0, [:dkim_fail]} = classify(broken, ok)
      assert :skip = classify(@message, ok)
      assert :skip = classify(signed, resolver([]))
      assert :defer = classify(signed, fn _ -> {:error, :temperror} end)
    end
  end

  describe "DKIMSigner" do
    @describetag :tmp_dir

    defp key_file(dir, key) do
      {:ed25519, seed} = key
      {pub, _} = :crypto.generate_key(:eddsa, :ed25519, seed)
      ec = {:ECPrivateKey, 1, seed, {:namedCurve, {1, 3, 101, 112}}, pub, :asn1_NOVALUE}
      pem = :public_key.pem_encode([:public_key.pem_entry_encode(:PrivateKeyInfo, ec)])

      path = Path.join(dir, "dkim.pem")
      File.write!(path, pem)
      path
    end

    defp sign_with(dir, key, raw, extra \\ []) do
      opts = [selector: "sel", domain: "example.com", private_key: key_file(dir, key)] ++ extra
      DKIMSigner.transform_data(raw, %{}, nil, opts)
    end

    test "adds a verifiable signature and leaves the message as it was", %{tmp_dir: dir, key: key} do
      {signed, _} = sign_with(dir, key, @message)

      assert [field, rest] = String.split(signed, "\r\nFrom:", parts: 2)
      assert String.starts_with?(field, "DKIM-Signature:")
      assert "From:" <> rest == @message

      assert [%{result: :pass}] =
               Feather.DKIM.verify(signed, resolver: resolver([{"example.com", key}]))
    end

    test "keeps an existing signature valid when re-signing", %{
      tmp_dir: dir,
      key: key,
      other: other
    } do
      # A multipart message whose MIME structure a decode/encode round
      # trip would rewrite.
      multipart =
        "From: alice@example.net\r\nTo: bob@example.org\r\nSubject: parts\r\n" <>
          "MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"b1\"\r\n\r\n" <>
          "--b1\r\nContent-Type: text/plain\r\n\r\nplain   text\r\n--b1\r\n" <>
          "Content-Type: text/html\r\n\r\n<p>html</p>\r\n--b1--\r\n"

      authored = sign(multipart, other, "example.net")
      {resigned, _} = sign_with(dir, key, authored)

      resolver = resolver([{"example.com", key}, {"example.net", other}])

      assert [%{result: :pass, domain: "example.com"}, %{result: :pass, domain: "example.net"}] =
               Feather.DKIM.verify(resigned, resolver: resolver)
    end

    test "passes the message through unsigned when the key is missing", %{tmp_dir: dir} do
      opts = [selector: "sel", domain: "example.com", private_key: Path.join(dir, "nope.pem")]
      assert {@message, %{}} = DKIMSigner.transform_data(@message, %{}, nil, opts)
    end

    test "refuses an :algorithm that does not match the key", %{tmp_dir: dir, key: key} do
      assert {@message, _} = sign_with(dir, key, @message, algorithm: :rsa_sha256)

      assert {"DKIM-Signature:" <> _, _} =
               sign_with(dir, key, @message, algorithm: :ed25519_sha256)
    end

    test "an exception leaves the message unsigned, and stays out of the log", %{
      tmp_dir: dir,
      key: key
    } do
      log =
        ExUnit.CaptureLog.capture_log(fn ->
          assert {@message, %{}} =
                   sign_with(dir, key, @message, canonicalization: {:relaxed, :foo})
        end)

      refute log =~ "Alice"
    end

    test "a :private_key that isn't a path is not logged, and doesn't raise", %{tmp_dir: dir} do
      pem = :public_key.pem_encode([{:RSAPrivateKey, "secret-key-bytes", :not_encrypted}])

      for bad <- [pem, {:rsa, :key}, %{key: 1}] do
        log =
          ExUnit.CaptureLog.capture_log(fn ->
            opts = [selector: "sel", domain: "example.com", private_key: bad]
            assert {@message, %{}} = DKIMSigner.transform_data(@message, %{}, nil, opts)
          end)

        assert log =~ "not signing with the configured :private_key"
        refute log =~ "BEGIN"
      end

      _ = dir
    end

    test "refuses an RSA key under 1024 bits", %{tmp_dir: dir} do
      key = :public_key.generate_key({:rsa, 512, 65_537})
      path = Path.join(dir, "short.pem")
      File.write!(path, :public_key.pem_encode([:public_key.pem_entry_encode(:RSAPrivateKey, key)]))

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          opts = [selector: "sel", domain: "example.com", private_key: path]
          assert {@message, %{}} = DKIMSigner.transform_data(@message, %{}, nil, opts)
        end)

      assert log =~ "under 1024 bits"
    end

    test "honours :canonicalization", %{tmp_dir: dir, key: key} do
      {signed, _} = sign_with(dir, key, @message, canonicalization: {:simple, :simple})
      assert signed =~ "c=simple/simple;"
    end
  end

  describe "deprecated opendkim-testmsg verifier" do
    @describetag :tmp_dir

    alias FeatherAdapters.OpenDKIMTestmsg

    # A stand-in for opendkim-testmsg: exits and prints as told.
    defp fake_bin(dir, exit_code, output \\ "") do
      path = Path.join(dir, "opendkim-testmsg")
      File.write!(path, "#!/bin/sh\ncat > /dev/null\necho '#{output}'\nexit #{exit_code}\n")
      File.chmod!(path, 0o755)
      path
    end

    test "is selected by verifier: :opendkim, or by :bin alone" do
      assert OpenDKIMTestmsg.selected?(verifier: :opendkim)
      assert OpenDKIMTestmsg.selected?(bin: "/usr/bin/opendkim-testmsg")
      refute OpenDKIMTestmsg.selected?([])
      refute OpenDKIMTestmsg.selected?(verifier: :builtin, bin: "/x")
      assert_raise ArgumentError, fn -> OpenDKIMTestmsg.selected?(verifier: :openarc) end
    end

    test "AuthResults.DKIM records the tool's single verdict", %{tmp_dir: dir, key: key} do
      signed = sign(@message, key)

      for {code, output, expected} <- [{0, "", :pass}, {1, "verification failed", :fail}] do
        state = AuthResults.DKIM.init_session(bin: fake_bin(dir, code, output))
        assert {:ok, meta, _} = AuthResults.DKIM.data(signed, %{}, state)

        assert [
                 %{
                   result: ^expected,
                   properties: [{"header.d", "example.com"}, {"header.s", "sel"}]
                 }
               ] =
                 meta.auth_results
      end

      state = AuthResults.DKIM.init_session(verifier: :opendkim, bin: fake_bin(dir, 0))

      assert {:ok, %{auth_results: [%{result: :none}]}, _} =
               AuthResults.DKIM.data(@message, %{}, state)
    end

    test "AuthResults.DKIM reports a missing binary as temperror", %{key: key} do
      state =
        AuthResults.DKIM.init_session(
          bin: "/nonexistent/opendkim-testmsg",
          on_temperror: :tempfail
        )

      assert {:halt, {:auth_deferred, :dkim}, _} =
               AuthResults.DKIM.data(sign(@message, key), %{}, state)
    end

    test "SpamFilters.DKIM keeps its old verdicts", %{tmp_dir: dir, key: key} do
      signed = sign(@message, key)

      classify = fn bin, raw ->
        state = SpamFilters.DKIM.init_filter(bin: bin)
        {verdict, _} = SpamFilters.DKIM.classify_data(raw, %{}, state)
        verdict
      end

      assert {:ham, -1.0, [:dkim_pass]} = classify.(fake_bin(dir, 0), signed)
      assert {:spam, 6.0, [:dkim_fail]} = classify.(fake_bin(dir, 1, "bad signature"), signed)
      assert :skip = classify.(fake_bin(dir, 1, "no signatures found"), @message)
      assert :defer = classify.("/nonexistent/opendkim-testmsg", signed)
    end
  end
end
