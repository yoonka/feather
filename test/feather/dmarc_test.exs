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
            "a@bank.example, b@bank.example"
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
            <<"a@", 0xFF, " x">>
          ] do
        assert from(value) == {:error, :bad_from}, inspect(value)
      end
    end

    test "long hostile values take linear time" do
      for value <- [
            String.duplicate(" ", 200_000),
            String.duplicate("(", 200_000),
            String.duplicate("a,", 100_000),
            String.duplicate("a@", 100_000)
          ] do
        {micros, _} = :timer.tc(fn -> from(value) end)
        assert micros < 2_000_000
      end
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

    test "strict: same domain" do
      assert DMARC.aligned?("Bank.COM.", "bank.com", :strict)
      refute DMARC.aligned?("mail.bank.com", "bank.com", :strict)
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
  end
end
