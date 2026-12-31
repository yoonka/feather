defmodule Feather.DKIMTest do
  use ExUnit.Case, async: true

  alias Feather.DKIM
  alias Feather.DKIM.{Canonicalization, Crypto, Key, Message, Result}

  # RFC 8463 Appendix A.3: one message with an ed25519-sha256 and an
  # rsa-sha256 signature. Continuation lines start with a single space.
  @rfc8463_message """
                   DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;
                    d=football.example.com; i=@football.example.com;
                    q=dns/txt; s=brisbane; t=1528637909; h=from : to :
                    subject : date : message-id : from : subject : date;
                    bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
                    b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus
                    Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==
                   DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
                    d=football.example.com; i=@football.example.com;
                    q=dns/txt; s=test; t=1528637909; h=from : to : subject :
                    date : message-id : from : subject : date;
                    bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
                    b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3
                    DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz
                    dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=
                   From: Joe SixPack <joe@football.example.com>
                   To: Suzie Q <suzie@shopping.example.net>
                   Subject: Is dinner ready?
                   Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
                   Message-ID: <20030712040037.46341.5F8J@football.example.com>

                   Hi.

                   We lost the game.  Are you hungry yet?

                   Joe.
                   """
                   |> String.replace("\n", "\r\n")

  @rfc8463_records %{
    "brisbane._domainkey.football.example.com" => [
      "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
    ],
    "test._domainkey.football.example.com" => [
      "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR" <>
        "iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC" <>
        "DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3" <>
        "Ip3G+2kryOTIKT+l/K4w3QIDAQAB"
    ]
  }

  @message "From: Alice <alice@example.com>\r\n" <>
             "To: Bob <bob@example.org>\r\n" <>
             "Subject:   Lunch \t on\r\n  Friday?\r\n" <>
             "Date: Wed, 09 Dec 2026 10:00:00 +0000\r\n" <>
             "Message-ID: <1@example.com>\r\n" <>
             "\r\n" <>
             "Shall we meet  at noon? \r\n" <>
             "\r\n\r\n"

  setup_all do
    rsa = {:rsa, :public_key.generate_key({:rsa, 2048, 65_537})}
    {:ok, ed} = Key.ed25519_private(:crypto.strong_rand_bytes(32))
    %{rsa: rsa, ed25519: ed}
  end

  defp resolver(records) do
    fn name ->
      case Map.fetch(records, name) do
        {:ok, txt} -> {:ok, txt}
        :error -> {:error, :no_key}
      end
    end
  end

  defp records_for(key, selector \\ "sel", domain \\ "example.com", extra \\ "") do
    %{"#{selector}._domainkey.#{domain}" => [Key.record(key) <> extra]}
  end

  defp sign!(raw, key, opts \\ []) do
    {:ok, signed} =
      DKIM.sign(
        raw,
        Keyword.merge([domain: "example.com", selector: "sel", private_key: key], opts)
      )

    signed
  end

  defp verify(raw, records, opts \\ []),
    do: DKIM.verify(raw, Keyword.put(opts, :resolver, resolver(records)))

  describe "RFC 8463 Appendix A" do
    test "both signatures verify" do
      assert [
               %Result{
                 result: :pass,
                 algorithm: :ed25519_sha256,
                 selector: "brisbane",
                 b: "/gCrinpc"
               },
               %Result{result: :pass, algorithm: :rsa_sha256, selector: "test"}
             ] = verify(@rfc8463_message, @rfc8463_records)
    end

    test "still verifies with bare LF line endings" do
      lf = String.replace(@rfc8463_message, "\r\n", "\n")
      assert [%Result{result: :pass}, %Result{result: :pass}] = verify(lf, @rfc8463_records)
    end

    test "a changed signed header fails the signature" do
      tampered = String.replace(@rfc8463_message, "Is dinner ready?", "Is lunch ready?")

      assert [%Result{result: :fail, reason: :bad_signature}, %Result{result: :fail}] =
               verify(tampered, @rfc8463_records)
    end

    test "a changed body fails the body hash" do
      tampered = String.replace(@rfc8463_message, "hungry", "full")

      assert [%Result{result: :fail, reason: :body_hash_mismatch}, _] =
               verify(tampered, @rfc8463_records)
    end

    test "an added From field breaks the over-signed signature" do
      tampered =
        String.replace(@rfc8463_message, "To: Suzie", "From: mallory@evil.example\r\nTo: Suzie")

      assert [%Result{result: :fail}, %Result{result: :fail}] = verify(tampered, @rfc8463_records)
    end
  end

  describe "sign then verify" do
    for algorithm <- [:rsa, :ed25519],
        hc <- [:simple, :relaxed],
        bc <- [:simple, :relaxed] do
      test "#{algorithm} with c=#{hc}/#{bc}", ctx do
        key = ctx[unquote(algorithm)]
        signed = sign!(@message, key, canonicalization: {unquote(hc), unquote(bc)})

        assert signed =~ "c=#{unquote(hc)}/#{unquote(bc)};"
        assert [%Result{result: :pass, domain: "example.com"}] = verify(signed, records_for(key))
      end
    end

    test "relaxed canonicalization survives whitespace changes in transit", %{rsa: key} do
      signed = sign!(@message, key)

      rewrapped =
        signed
        |> String.replace("Subject:   Lunch \t on\r\n  Friday?", "subject: Lunch on Friday?")
        |> String.replace("at noon? \r\n\r\n\r\n", "at noon?\r\n")

      assert [%Result{result: :pass}] = verify(rewrapped, records_for(key))
    end

    test "simple canonicalization does not", %{rsa: key} do
      signed = sign!(@message, key, canonicalization: {:simple, :simple})
      rewrapped = String.replace(signed, "Subject:   Lunch", "Subject: Lunch")

      assert [%Result{result: :fail}] = verify(rewrapped, records_for(key))
    end

    test "the signature field is folded to short lines", %{rsa: key} do
      [field | _] = sign!(@message, key) |> String.split("\r\nFrom:")

      for line <- String.split(field, "\r\n") do
        assert byte_size(line) <= 80, "line too long: #{inspect(line)}"
      end
    end

    test "signs every instance of a repeated field and over-signs From", %{ed25519: key} do
      raw = "Received: a\r\nTo: x@example.org\r\nTo: y@example.org\r\n" <> @message
      signed = sign!(raw, key, timestamp: false)

      [field | _] = String.split(signed, "\r\nReceived:")
      h = Regex.run(~r/h=([^;]+);/, String.replace(field, ~r/\s+/, "")) |> List.last()

      assert h == "from:subject:date:to:to:to:message-id:from"
      refute field =~ "t="
    end

    test "returns the message in CRLF form with the field first", %{ed25519: key} do
      signed = sign!(String.replace(@message, "\r\n", "\n"), key)

      assert String.starts_with?(signed, "DKIM-Signature: v=1; a=ed25519-sha256;")
      refute signed =~ ~r/[^\r]\n/
    end

    test "refuses a message without From", %{rsa: key} do
      assert DKIM.sign("Subject: x\r\n\r\nhi\r\n",
               domain: "example.com",
               selector: "s",
               private_key: key
             ) ==
               {:error, :no_from}
    end

    test "i= must be within d=", %{rsa: key} do
      assert {:ok, signed} =
               DKIM.sign(@message,
                 domain: "example.com",
                 selector: "sel",
                 private_key: key,
                 identity: "alice@mail.example.com"
               )

      assert [%Result{result: :pass, identity: "alice@mail.example.com"}] =
               verify(signed, records_for(key))

      assert DKIM.sign(@message,
               domain: "example.com",
               selector: "sel",
               private_key: key,
               identity: "alice@example.org"
             ) == {:error, :identity_mismatch}
    end
  end

  describe "verification results" do
    test "no signature gives an empty list" do
      assert DKIM.verify(@message, resolver: fn _ -> flunk("queried") end) == []
    end

    test "a missing key is a permerror, a DNS failure a temperror", %{rsa: key} do
      signed = sign!(@message, key)

      assert [%Result{result: :permerror, reason: :no_key}] = verify(signed, %{})

      assert [%Result{result: :temperror}] =
               DKIM.verify(signed, resolver: fn _ -> {:error, :temperror} end)
    end

    test "a revoked key is a permerror", %{rsa: key} do
      signed = sign!(@message, key)

      assert [%Result{result: :permerror, reason: :key_revoked}] =
               verify(signed, %{"sel._domainkey.example.com" => ["v=DKIM1; p="]})
    end

    test "a key of the wrong type is a permerror", %{rsa: rsa, ed25519: ed} do
      signed = sign!(@message, rsa)

      assert [%Result{result: :permerror, reason: :inapplicable_key}] =
               verify(signed, records_for(ed))
    end

    test "an expired signature fails", %{rsa: key} do
      signed = sign!(@message, key, timestamp: 1_000, expires_in: 60)

      assert [%Result{result: :pass}] = verify(signed, records_for(key), now: 1_060)

      assert [%Result{result: :fail, reason: :signature_expired}] =
               verify(signed, records_for(key), now: 1_061)
    end

    test "t=y marks the result as testing, on failures too", %{rsa: key} do
      signed = sign!(@message, key)
      testing = records_for(key, "sel", "example.com", "; t=y")
      broken = String.replace(signed, "at noon?", "at one?")

      assert [%Result{result: :fail, reason: :body_hash_mismatch, testing: true}] =
               verify(broken, testing)

      assert [%Result{result: :pass, testing: true}] =
               verify(signed, records_for(key, "sel", "example.com", "; t=y"))
    end

    test "t=s requires i= to be exactly d=", %{rsa: key} do
      {:ok, signed} =
        DKIM.sign(@message,
          domain: "example.com",
          selector: "sel",
          private_key: key,
          identity: "@mail.example.com"
        )

      assert [%Result{result: :permerror, reason: :identity_mismatch}] =
               verify(signed, records_for(key, "sel", "example.com", "; t=s"))
    end

    test "rsa-sha1 is not accepted (RFC 8301)", %{rsa: key} do
      signed = sign!(@message, key) |> String.replace("a=rsa-sha256", "a=rsa-sha1")

      assert [%Result{result: :permerror, reason: :unsupported_algorithm, domain: "example.com"}] =
               verify(signed, records_for(key))
    end

    test "a signature that does not cover From is a permerror", %{rsa: key} do
      # sign/2 covers From even when told not to.
      signed = sign!(@message, key, headers: ["subject"], oversign: [])
      assert [%Result{result: :pass}] = verify(signed, records_for(key))

      signed = String.replace(signed, ~r/h=from:\s*/, "h=")

      assert [%Result{result: :permerror, reason: :from_not_signed}] =
               verify(signed, records_for(key))
    end

    test "garbage in the field is a permerror" do
      raw = "DKIM-Signature: this is not a tag list\r\n" <> @message
      assert [%Result{result: :permerror, reason: :malformed_signature}] = verify(raw, %{})
    end

    test "l= limits the body hash to the first l octets", %{rsa: key} do
      # sign/2 never sets l= (it lets anyone append content), so build the
      # field from the building blocks, as ARC code will.
      sign_with_length = fn l ->
        message = Message.parse(@message)
        body = Canonicalization.body(:relaxed, message.body)
        bh = body |> binary_part(0, min(l, byte_size(body))) |> Crypto.hash() |> Base.encode64()

        unsigned =
          "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com;\r\n" <>
            "\ts=sel; l=#{l}; h=from:subject; bh=#{bh}; b="

        data =
          Canonicalization.header_data(
            :relaxed,
            Message.select(message, ["from", "subject"]),
            unsigned
          )

        unsigned <> Base.encode64(Crypto.sign(:rsa_sha256, data, key)) <> "\r\n"
      end

      body_length = byte_size(Canonicalization.body(:relaxed, Message.parse(@message).body))
      appended = @message <> "Appended by a list.\r\n"

      assert [%Result{result: :pass}] =
               verify(sign_with_length.(body_length) <> @message, records_for(key))

      assert [%Result{result: :neutral, reason: :unsigned_content}] =
               verify(sign_with_length.(body_length) <> appended, records_for(key))

      assert [%Result{result: :fail, reason: :body_hash_mismatch}] =
               verify(sign_with_length.(body_length + 5) <> appended, records_for(key))

      assert [%Result{result: :fail, reason: :body_too_short}] =
               verify(sign_with_length.(99_999) <> @message, records_for(key))
    end

    test "absurd tag values are permerrors, and cheap" do
      spaces = String.duplicate(" ", 200_000)
      digits = String.duplicate("9", 2_100_000)

      field = fn tag ->
        "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel; h=from; " <>
          "bh=YQ==; b=YQ==; " <> tag <> "\r\n" <> @message
      end

      # An empty tag, too.
      for tag <- [
            "; n=x",
            "l=" <> digits,
            "t=" <> digits,
            "x=" <> digits,
            "t=+1",
            "l=-1",
            "l=1 2",
            "z=a#{spaces}b"
          ] do
        {micros, results} = :timer.tc(fn -> verify(field.(tag), %{}) end)
        assert [%Result{result: :permerror}] = results
        assert micros < 2_000_000
      end
    end

    test "i= must hold an address within d=", %{rsa: key} do
      for i <- ["example.com", "@evil.test", "x@notexample.com"] do
        field =
          "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel; h=from; " <>
            "bh=YQ==; b=YQ==; i=#{i}\r\n"

        assert [%Result{result: :permerror, reason: :identity_mismatch}] =
                 verify(field <> @message, records_for(key))
      end
    end

    test ":timeout covers all the key lookups together", %{rsa: key} do
      signed = Enum.reduce(1..5, @message, fn n, m -> sign!(m, key, selector: "s#{n}") end)

      calls = :counters.new(1, [])

      slow = fn _ ->
        :counters.add(calls, 1, 1)
        Process.sleep(60)
        {:error, :temperror}
      end

      results = DKIM.verify(signed, resolver: slow, timeout: 100)
      assert Enum.map(results, & &1.result) == List.duplicate(:temperror, 5)
      # 60 ms each against 100 ms in all: a slow machine makes fewer, never more.
      assert :counters.get(calls, 1) <= 2
    end

    test "a slow domain does not use up the time of one aligned with From", %{rsa: key} do
      # The author's signature, with one on top from a domain whose DNS hangs.
      signed =
        @message
        |> sign!(key)
        |> sign!(key, domain: "silent.example", selector: "s")

      records = records_for(key)

      resolver = fn
        "s._domainkey.silent.example" ->
          Process.sleep(150)
          {:error, :temperror}

        name ->
          resolver(records).(name)
      end

      assert [
               %Result{domain: "silent.example", result: :temperror},
               %Result{domain: "example.com", result: :pass}
             ] = DKIM.verify(signed, resolver: resolver, timeout: 100)
    end

    test "hashing and RSA don't count towards :timeout", %{rsa: key} do
      # A body that takes a while to canonicalize, and a fast lookup.
      big = @message <> String.duplicate("a \t b  c\r\n", 300_000)
      signed = sign!(big, key)

      assert [%Result{result: :pass}] = verify(signed, records_for(key), timeout: 1)
    end

    test "a signature field over 8 KB is a permerror, without parsing it" do
      field =
        "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel; h=from; bh=YQ==; b=YQ==; q=" <>
          String.duplicate(":", 1_000_000) <> "\r\n"

      {micros, results} = :timer.tc(fn -> verify(field <> @message, %{}) end)
      assert [%Result{result: :permerror, reason: :signature_too_long}] = results
      assert micros < 1_000_000
    end

    test ":only_domains examines a bounded number of fields" do
      field =
        "DKIM-Signature: v=1; a=rsa-sha256; d=other.example; s=sel; h=from; bh=YQ==; b=YQ==\r\n"

      raw = String.duplicate(field, 100_000) <> @message
      seen = :counters.new(1, [])

      DKIM.verify(raw,
        resolver: resolver(%{}),
        only_domains: fn _ ->
          :counters.add(seen, 1, 1)
          false
        end
      )

      assert :counters.get(seen, 1) == 50
    end

    test "a feather session accepts the signed header: no folded line looks like a field",
         %{rsa: key} do
      headers = ~w(from to subject date message-id mime-version content-type reply-to cc)

      raw =
        "From: a@example.com\r\nTo: b@example.org\r\nSubject: s\r\nDate: d\r\n" <>
          "Message-ID: <1@example.com>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n" <>
          "Reply-To: c@example.com\r\nCc: d@example.org\r\n\r\nbody\r\n"

      signed = sign!(raw, key, headers: headers)
      [field | _] = String.split(signed, "\r\nFrom:")

      for line <- String.split(field, "\r\n") do
        refute line =~ ~r/\A[ \t]+[A-Za-z][A-Za-z0-9\-]*:\s/, line
      end

      assert field =~ "h=from:to:subject:"
      assert [%Result{result: :pass}] = verify(signed, records_for(key))
    end

    test "checks at most :max_signatures fields", %{rsa: key} do
      signed = @message |> sign!(key) |> sign!(key) |> sign!(key)
      assert length(verify(signed, records_for(key))) == 3
      assert length(verify(signed, records_for(key), max_signatures: 2)) == 2
    end

    test "each of several signatures is checked on its own", %{rsa: rsa, ed25519: ed} do
      signed = @message |> sign!(rsa) |> sign!(ed, selector: "ed", domain: "example.net")
      records = Map.merge(records_for(rsa), records_for(ed, "ed", "example.net"))

      assert [
               %Result{result: :pass, domain: "example.net", algorithm: :ed25519_sha256},
               %Result{result: :pass, domain: "example.com", algorithm: :rsa_sha256}
             ] = verify(signed, records)
    end
  end

  describe "interoperability with gen_smtp's signer" do
    test "verifies a message signed by :mimemail", %{rsa: {:rsa, rsa}} do
      pem = :public_key.pem_encode([:public_key.pem_entry_encode(:RSAPrivateKey, rsa)])

      # gen_smtp only implements simple body canonicalization.
      for canon <- [{:simple, :simple}, {:relaxed, :simple}] do
        signed =
          :mimemail.encode(
            {"text", "plain",
             [
               {"From", "alice@example.com"},
               {"To", "bob@example.org"},
               {"Subject", "Interop test"},
               {"Message-ID", "<interop@example.com>"}
             ], %{}, "Hello,\r\n\r\nthis was signed by gen_smtp.  \r\n"},
            dkim: [s: "sel", d: "example.com", c: canon, private_key: {:pem_plain, pem}]
          )

        assert [%Result{result: :pass}] = verify(signed, records_for({:rsa, rsa})),
               "failed for c=#{inspect(canon)}"
      end
    end
  end

  describe "cost per signature" do
    test "the From field is read once, not once per signature", %{rsa: key} do
      # A From of many addresses in one domain, and ten signatures whose
      # keys don't exist: the sort by alignment parsed From for each.
      addresses = Enum.map_join(1..20_000, ",\r\n ", &"u#{&1}@example.com")
      raw = "From: " <> addresses <> "\r\nSubject: x\r\n\r\nbody\r\n"
      signed = Enum.reduce(1..10, raw, fn n, m -> sign!(m, key, selector: "s#{n}") end)

      {one, _} = :timer.tc(fn -> Feather.DMARC.from_domain(signed) end)
      {all, results} = :timer.tc(fn -> verify(signed, %{}) end)

      assert length(results) == 10
      assert Enum.all?(results, &(&1.result == :permerror))
      # Ten parses would take ten times one; allow for the rest of the work.
      assert all < one * 4 + 200_000
    end
  end
end
