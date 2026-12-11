defmodule Feather.AddressTest do
  use ExUnit.Case, async: true

  alias Feather.Address

  doctest Feather.Address

  describe "to_ascii/1" do
    test "IDNA 2008, lowercase and NFC first" do
      assert Address.to_ascii("ПРИМЕР.рф") == {:ok, "xn--e1afmkfd.xn--p1ai"}
      assert Address.to_ascii("faß.de") == {:ok, "xn--fa-hia.de"}
      # "é" as e + combining acute (NFD) is the same name as the precomposed one.
      assert Address.to_ascii("café.fr") == Address.to_ascii("café.fr")
      assert Address.to_ascii("XN--E1AFMKFD.xn--p1ai") == {:ok, "xn--e1afmkfd.xn--p1ai"}
    end

    test "ASCII domains are only lowercased, never refused for IDNA rules" do
      assert Address.to_ascii("Ex_Ample.COM") == {:ok, "ex_ample.com"}
      assert Address.to_ascii("localhost") == {:ok, "localhost"}
    end

    test "refuses names IDNA 2008 disallows" do
      for bad <- ["😀.com", "a☃.com", "", ".", "пример..рф", "-пример.рф", <<0xFF, ".com">>] do
        assert Address.to_ascii(bad) == {:error, :invalid_domain}, inspect(bad)
      end
    end

    test "address literals pass through" do
      assert Address.to_ascii("[192.0.2.1]") == {:ok, "[192.0.2.1]"}
      assert Address.to_ascii("[IPv6:2001:db8::1]") == {:ok, "[IPv6:2001:db8::1]"}

      for bad <- ["[192.0.2.1", "[]", "[пример]", "[a]b", "[a][b]"] do
        assert Address.to_ascii(bad) == {:error, :invalid_domain}, bad
      end
    end
  end

  describe "normalize/1" do
    test "keeps the local part exactly, converts the domain" do
      assert Address.normalize("Иван.Петров@Пример.рф") ==
               {:ok, "Иван.Петров@xn--e1afmkfd.xn--p1ai"}

      assert Address.normalize("User@Example.COM") == {:ok, "User@example.com"}

      for bad <- [
            "victim@evil.test@local.test",
            ~s("a@b"@example.com),
            "victim@evil.test> ORCPT=rfc822;x@local.test",
            "x> NOTIFY=NEVER@local.test",
            "a\r\nRSET@local.test"
          ] do
        assert Address.normalize(bad) == {:error, :invalid_address}, bad
      end
    end

    test "null sender and domainless addresses are unchanged" do
      assert Address.normalize("") == {:ok, ""}
      assert Address.normalize("Postmaster") == {:ok, "Postmaster"}
    end

    test "errors" do
      assert Address.normalize("a@😀.com") == {:error, :invalid_domain}
      assert Address.normalize(<<"a", 0xFF, "@example.com">>) == {:error, :invalid_utf8}
    end
  end

  test "same_domain?/2 and to_unicode/1" do
    assert Address.to_ascii("evil.test。") == {:ok, "evil.test"}
    assert Address.to_ascii!(~c"Example.com") == "example.com"
    assert Address.same_domain?("пример.рф", "xn--e1afmkfd.xn--p1ai")
    refute Address.same_domain?("faß.de", "fass.de")
    assert Address.to_unicode("example.com") == "example.com"
    assert Address.to_unicode("xn--zzzz.com") == "xn--zzzz.com"
  end

  test "needs_smtputf8?/1 works on whole messages and iodata" do
    refute Address.needs_smtputf8?(["From: a@xn--e1afmkfd.xn--p1ai\r\n", "\r\nhi\r\n"])
    assert Address.needs_smtputf8?("Subject: Привет\r\n\r\nhi\r\n")
  end
end
