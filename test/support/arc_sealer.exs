# A minimal sealer written from RFC 8617 §5.1, independent of the
# validator: adds ARC Set N+1 on top of `raw`.
defmodule Feather.Test.ARCSealer do
  @moduledoc false
  alias Feather.DKIM.{Canonicalization, Crypto, Message}

  def seal(raw, key, domain, opts \\ []) do
    message = Message.parse(raw)
    n = Message.count(message, "arc-seal") + 1
    i = Keyword.get(opts, :instance, n)
    cv = Keyword.get(opts, :cv, if(n == 1, do: "none", else: "pass"))
    selector = Keyword.get(opts, :selector, "arc")
    algorithm = Crypto.algorithm_name(Crypto.algorithm_for(key))
    ar = Keyword.get(opts, :ar, "mx.#{domain}; spf=pass smtp.mailfrom=example.com")

    aar = "ARC-Authentication-Results: i=#{i}; #{ar}\r\n"

    h = Keyword.get(opts, :headers, ~w(from to subject date message-id))
    bh = Canonicalization.body(:relaxed, message.body) |> Crypto.hash() |> Base.encode64()

    ams_unsigned =
      "ARC-Message-Signature: i=#{i}; a=#{algorithm}; c=relaxed/relaxed;\r\n" <>
        "\td=#{domain}; s=#{selector}; h=#{Enum.join(h, ":")};\r\n\tbh=#{bh}; b="

    ams_data = Canonicalization.header_data(:relaxed, Message.select(message, h), ams_unsigned)

    ams =
      ams_unsigned <>
        Base.encode64(Crypto.sign(Crypto.algorithm_for(key), ams_data, key)) <> "\r\n"

    extra = Keyword.get(opts, :seal_extra, "")

    as_unsigned =
      "ARC-Seal: i=#{i}; a=#{algorithm}; cv=#{cv};#{extra}\r\n\td=#{domain}; s=#{selector}; b="

    earlier =
      for j <- 1..(n - 1)//1,
          name <- ~w(arc-authentication-results arc-message-signature arc-seal) do
        message
        |> Message.fields(name)
        |> Enum.find(&(&1 =~ ~r/(?:\A[^:]+:|;)\s*i=#{j}\s*(?:;|\z)/))
      end

    as_data =
      IO.iodata_to_binary([
        Enum.map(earlier, &Canonicalization.header(:relaxed, &1)),
        Canonicalization.header(:relaxed, aar),
        Canonicalization.header(:relaxed, ams),
        Canonicalization.signature_field(:relaxed, as_unsigned)
      ])

    as =
      as_unsigned <>
        Base.encode64(Crypto.sign(Crypto.algorithm_for(key), as_data, key)) <> "\r\n"

    as <> ams <> aar <> Message.to_crlf(raw)
  end
end
