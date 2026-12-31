defmodule Feather.DKIM.CanonicalizationTest do
  use ExUnit.Case, async: true

  alias Feather.DKIM.{Canonicalization, Message, TagList}

  # RFC 6376 §3.4.6 example, with <SP>, <HTAB> and <CRLF> written out.
  @example "A: X\r\nB : Y\t\r\n\tZ  \r\n\r\n C \r\nD \t E\r\n\r\n\r\n"

  describe "RFC 6376 §3.4.6 example" do
    setup do
      %{message: Message.parse(@example)}
    end

    test "relaxed header canonicalization", %{message: message} do
      canonical =
        message.headers
        |> Enum.map(fn {_name, text} -> Canonicalization.header(:relaxed, text) end)
        |> IO.iodata_to_binary()

      assert canonical == "a:X\r\nb:Y Z\r\n"
    end

    test "simple header canonicalization leaves fields unchanged", %{message: message} do
      canonical =
        message.headers
        |> Enum.map(fn {_name, text} -> Canonicalization.header(:simple, text) end)
        |> IO.iodata_to_binary()

      assert canonical == "A: X\r\nB : Y\t\r\n\tZ  \r\n"
    end

    test "relaxed body canonicalization", %{message: message} do
      assert Canonicalization.body(:relaxed, message.body) == " C\r\nD E\r\n"
    end

    test "simple body canonicalization", %{message: message} do
      assert Canonicalization.body(:simple, message.body) == " C \r\nD \t E\r\n"
    end
  end

  describe "body edge cases" do
    test "an empty body is CRLF under simple and empty under relaxed" do
      assert Canonicalization.body(:simple, "") == "\r\n"
      assert Canonicalization.body(:relaxed, "") == ""
      assert Canonicalization.body(:simple, "\r\n\r\n") == "\r\n"
      assert Canonicalization.body(:relaxed, "  \r\n\r\n") == ""
    end

    test "a missing final CRLF is added" do
      assert Canonicalization.body(:simple, "abc") == "abc\r\n"
      assert Canonicalization.body(:relaxed, "abc  ") == "abc\r\n"
    end

    test "non-UTF-8 octets pass through" do
      body = <<0xFF, 0xFE, " \t x", 0x80, "\r\n">>
      assert Canonicalization.body(:relaxed, body) == <<0xFF, 0xFE, " x", 0x80, "\r\n">>
    end
  end

  describe "strip_b_value/1" do
    test "removes the b= value and keeps bh=" do
      field = "DKIM-Signature: v=1; bh=abc=; b=XYZ\r\n\t123==\r\n"
      assert Canonicalization.strip_b_value(field) == "DKIM-Signature: v=1; bh=abc=; b="
    end

    test "works when b= is not the last tag" do
      field = "DKIM-Signature: v=1; b = XYZ\r\n 123; bh=abc=; d=example.com\r\n"

      assert Canonicalization.strip_b_value(field) ==
               "DKIM-Signature: v=1; b =; bh=abc=; d=example.com"
    end
  end

  describe "parse/1" do
    test "c= values" do
      assert Canonicalization.parse(nil) == {:ok, {:simple, :simple}}
      assert Canonicalization.parse("relaxed") == {:ok, {:relaxed, :simple}}
      assert Canonicalization.parse("Relaxed/Relaxed") == {:ok, {:relaxed, :relaxed}}
      assert Canonicalization.parse("simple/odd") == {:error, :bad_canonicalization}
    end
  end

  describe "Message" do
    test "keeps field text byte-exact and splits the body" do
      raw = "Subject: a\r\n  folded\r\nFrom: x@example.com\r\n\r\nbody\r\n"
      message = Message.parse(raw)

      assert message.headers == [
               {"subject", "Subject: a\r\n  folded\r\n"},
               {"from", "From: x@example.com\r\n"}
             ]

      assert message.body == "body\r\n"
    end

    test "converts bare LF line endings to CRLF" do
      message = Message.parse("From: x@example.com\nTo: y@example.com\n\nhi\n")
      assert [{"from", "From: x@example.com\r\n"}, {"to", _}] = message.headers
      assert message.body == "hi\r\n"
    end

    test "a message without a body" do
      assert %Message{headers: [{"from", _}], body: ""} = Message.parse("From: x@example.com\r\n")
    end

    test "select/3 takes the bottom-most unused instance and skips missing names" do
      message = Message.parse("Received: 1\r\nX: a\r\nReceived: 2\r\nX: b\r\n\r\n")

      assert Message.select(message, ["received", "x", "received", "received", "nope"]) ==
               ["Received: 2\r\n", "X: b\r\n", "Received: 1\r\n"]
    end

    test "select/3 never selects excluded fields" do
      message = Message.parse("X: a\r\nX: b\r\n\r\n")
      assert Message.select(message, ["x"], ["X: b\r\n"]) == ["X: a\r\n"]
    end
  end

  describe "TagList" do
    test "parses tags, trimming folding whitespace" do
      assert TagList.parse(" v=1;\r\n\ta = rsa-sha256 ; d=example.com;") ==
               {:ok, %{"v" => "1", "a" => "rsa-sha256", "d" => "example.com"}}
    end

    test "keeps inner whitespace and = signs in values" do
      assert {:ok, %{"b" => "ab\r\n cd=="}} = TagList.parse("b=ab\r\n cd==")
    end

    test "rejects duplicate and malformed tags" do
      assert TagList.parse("a=1; a=2") == {:error, :duplicate_tag}
      assert TagList.parse("a=1; junk") == {:error, :malformed_tag}
      assert TagList.parse("1a=1") == {:error, :invalid_tag_name}
    end
  end

  describe "cost" do
    test "relaxed canonicalization is linear, whatever the whitespace" do
      # 4 MB of single-letter words: two million runs of whitespace.
      for body <- [String.duplicate("a ", 2_000_000), String.duplicate("a \t b  \r\n", 400_000)] do
        {micros, _} = :timer.tc(fn -> Feather.DKIM.Canonicalization.body(:relaxed, body) end)
        # Linear takes a fraction of a second; per-match regex work took seconds.
        assert micros < 5_000_000
      end

      header = "Subject:" <> String.duplicate(" a\t", 500_000) <> "\r\n"
      {micros, _} = :timer.tc(fn -> Feather.DKIM.Canonicalization.header(:relaxed, header) end)
      assert micros < 5_000_000
    end
  end
end
