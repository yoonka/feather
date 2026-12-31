defmodule Feather.DMARCTest do
  use ExUnit.Case, async: true

  alias Feather.DMARC
  alias FeatherAdapters.AuthResults
  alias FeatherAdapters.SpamFilters

  doctest Feather.DMARC

  defp from(value), do: DMARC.from_domain("From: #{value}\r\nSubject: hi\r\n\r\nbody")

  describe "from_domain/1" do
    test "finds the address, not what surrounds it" do
      for value <- [
            "ceo@bank.example",
            "<ceo@bank.example>",
            "CEO <ceo@Bank.Example>",
            "Bank@Support <ceo@bank.example>",
            ~s("Support <x@evil.test>" <ceo@bank.example>),
            ~s("a \\" b@evil.test" <ceo@bank.example>),
            "(x@evil.test (nested)) ceo@bank.example",
            "ceo@bank.example (x@evil.test)",
            ~s(<"x@evil.test"@bank.example>),
            "Doe, Jane <ceo@bank.example>",
            "CEO\r\n <ceo@bank.example>",
            "ceo@bank.example.",
            "a@bank.example, b@bank.example",
            "ceo@bank.example\t \t",
            " \t ceo@bank.example \t",
            ~s("a b"@bank.example),
            "CEO <ceo(x)@bank.example>"
          ] do
        assert from(value) == {:ok, "bank.example"}, value
      end
    end

    test "addresses in different domains, and several fields" do
      assert from("a@bank.example, b@evil.test") == {:error, :multiple_from}
      assert from("a@bank.example, X <b@evil.test>") == {:error, :multiple_from}

      for second <- ["From", "FROM", "From ", "from\t"] do
        message = "From: a@bank.example\r\n#{second}: a@bank.example\r\n\r\n"
        assert DMARC.from_domain(message) == {:error, :multiple_from}, second
      end
    end

    test "a line of CR alone does not end the header" do
      # As Feather.DKIM.Message reads it: the second From is a header field.
      message =
        "From: x@evil.example\r\nSubject: s\r\n\r\r\nFrom: CEO <ceo@bank.example>\r\n\r\n"

      assert DMARC.from_domain(message) == {:error, :multiple_from}
    end

    test "whitespace before the colon" do
      assert DMARC.from_domain("From : a@bank.example\r\n\r\n") == {:ok, "bank.example"}
    end

    test "no From: absent, or only in the body" do
      for message <- ["", "Subject: x\r\n\r\nFrom: a@b.test", "Subject: x\n\nFrom: a@b.test"] do
        assert DMARC.from_domain(message) == {:error, :no_from}
      end

      assert DMARC.from_domain("X-From: a@b.test\r\nFrom: c@d.test\r\n\r\n") == {:ok, "d.test"}
    end

    test "malformed" do
      for value <- [
            "",
            "Nobody",
            "undisclosed:;",
            "user@bank.example@evil.test",
            "<user@bank.example@evil.test>",
            "<@evil.test:user@bank.example>",
            "a@bank.example <b@evil.test> <c@bank.example>",
            "<a@bank.example",
            ~s("a@bank.example),
            "(a@bank.example",
            "a@x..example",
            "@bank.example",
            "a@",
            <<"a@", 0xFF, " x">>,
            <<"a@", 0xFF>>,
            # Text after the domain names no other domain: the address is
            # malformed.
            "ceo@bank.example\u00A0",
            ~s(ceo@bank.example""),
            "ceo@bank.example)",
            "ceo@bank.example'",
            ~s(ceo@bank.example"".evil.example),
            "ceo@bank.example(x).evil.example",
            "<ceo@bank.example(x).evil.example>"
          ] do
        assert from(value) == {:error, :bad_from}, inspect(value)
      end
    end

    test "long hostile values take linear time" do
      for value <- [
            String.duplicate(" ", 200_000),
            String.duplicate("(", 200_000),
            String.duplicate("a,", 100_000),
            String.duplicate("a@", 100_000),
            "a@b" <> String.duplicate(" \t", 100_000) <> "c"
          ] do
        # Linear takes well under a second; quadratic would take minutes.
        {micros, _} = :timer.tc(fn -> from(value) end)
        assert micros < 10_000_000
      end
    end

    test "a From field over 32 KB is refused unread, in little time and memory" do
      # Many short pieces: what made the parse take gigabytes.
      big = String.duplicate("x,", 5_000_000) <> "a@b.test"
      message = "From: " <> big <> "\r\n\r\nbody\r\n"

      task =
        Task.async(fn ->
          {micros, result} = :timer.tc(fn -> Feather.DMARC.from_domain(message) end)
          {micros, result, :erlang.process_info(self(), :memory)}
        end)

      {micros, result, {:memory, memory}} = Task.await(task, 30_000)
      assert result == {:error, :bad_from}
      assert micros < 1_000_000
      assert memory < 50_000_000

      # Up to the limit a field is read as before.
      fits = String.duplicate("x,", 16_000) <> "a@b.test"
      assert byte_size(fits) <= 32_768
      assert from(fits) == {:ok, "b.test"}
    end

    test "a letter or mark that shows as nothing after the domain makes it malformed" do
      for char <- [0x3164, 0x115F, 0xFFA0, 0x034F, 0xFE0F, 0xE0100] do
        assert from("ceo@bank.example" <> <<char::utf8>>) == {:error, :bad_from},
               "U+" <> Integer.to_string(char, 16)
      end

      assert from("ceo@bänk.example") == {:ok, "bänk.example"}
    end
  end

  describe "aligned?/3" do
    test "relaxed: same organizational domain" do
      assert DMARC.aligned?("mail.bank.example", "news.bank.example", :relaxed)
      assert DMARC.aligned?("bank.co.uk", "a.b.bank.co.uk", :relaxed)
      assert DMARC.aligned?("Bank.COM.", "bank.com", :relaxed)

      refute DMARC.aligned?("a.co.uk", "b.co.uk", :relaxed)
      refute DMARC.aligned?("co.uk", "bank.co.uk", :relaxed)
      refute DMARC.aligned?("a.github.io", "b.github.io", :relaxed)
      refute DMARC.aligned?("evilbank.com", "bank.com", :relaxed)
    end

    test "relaxed: internationalized public suffixes, in A-labels" do
      # 公司.cn and 東京.jp are public suffixes, listed in Unicode.
      refute DMARC.aligned?("evil.xn--55qx5d.cn", "victim.xn--55qx5d.cn", :relaxed)
      refute DMARC.aligned?("a.xn--1lqs71d.jp", "b.xn--1lqs71d.jp", :relaxed)
      assert DMARC.aligned?("mail.bank.xn--55qx5d.cn", "bank.xn--55qx5d.cn", :relaxed)

      assert DMARC.organizational_domain("a.b.bank.xn--55qx5d.cn") == "bank.xn--55qx5d.cn"
      assert DMARC.organizational_domain("xn--55qx5d.cn") == "xn--55qx5d.cn"
      # A label that isn't valid Punycode is taken as written.
      assert DMARC.organizational_domain("a.xn--zz!.example") == "xn--zz!.example"
    end

    test "strict: same domain" do
      assert DMARC.aligned?("Bank.COM.", "bank.com", :strict)
      refute DMARC.aligned?("mail.bank.com", "bank.com", :strict)
    end
  end

  describe "Punycode" do
    alias Feather.DMARC.Punycode

    test "decodes A-labels" do
      assert Punycode.decode("55qx5d") == {:ok, "公司"}
      assert Punycode.decode("mnchen-3ya") == {:ok, "münchen"}
      assert Punycode.decode("e1afmkfd") == {:ok, "пример"}
      # RFC 3492 §7.1 (A), Arabic
      assert Punycode.decode("egbpdaj6bu4bxfgehfvwxn") ==
               {:ok, "ليهمابتكلموشعربي؟"}
    end

    test "refuses what isn't Punycode" do
      for bad <- ["zz!", String.duplicate("9", 60), String.duplicate("a", 64), "99999999"] do
        assert Punycode.decode(bad) == :error, bad
      end
    end
  end

  # No DNS: these never get as far as the DMARC record.
  describe "the adapters, on several From fields" do
    @message "From: a@bank.example\r\nFrom: b@bank.example\r\n\r\nx"

    test "SpamFilters.DMARC" do
      state = SpamFilters.DMARC.init_filter([])

      assert {{:spam, 10.0, [:dmarc_fail, :multiple_from]}, _} =
               SpamFilters.DMARC.classify_data(@message, %{}, state)

      state = SpamFilters.DMARC.init_filter(mode: :report_only)

      assert {{:ham, 10.0, [:dmarc_fail, :multiple_from, :report_only]}, _} =
               SpamFilters.DMARC.classify_data(@message, %{}, state)
    end

    test "AuthResults.DMARC" do
      state = AuthResults.DMARC.init_session([])
      assert {:ok, meta, _} = AuthResults.DMARC.data(@message, %{}, state)
      assert [%{method: :dmarc, result: :permerror}] = meta.auth_results

      state = AuthResults.DMARC.init_session(on_fail: :reject)
      assert {:halt, reason, _} = AuthResults.DMARC.data(@message, %{}, state)
      assert "550 5.7.1 " <> _ = AuthResults.DMARC.format_reason(reason)
    end

    test "no From at all: permerror, not refused, and skipped" do
      message = "Subject: x\r\n\r\nbody"

      state = AuthResults.DMARC.init_session(on_fail: :reject)
      assert {:ok, meta, _} = AuthResults.DMARC.data(message, %{}, state)
      assert [%{method: :dmarc, result: :permerror}] = meta.auth_results

      state = SpamFilters.DMARC.init_filter([])
      assert {:skip, _} = SpamFilters.DMARC.classify_data(message, %{}, state)
    end
  end
end
