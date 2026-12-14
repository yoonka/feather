defmodule FeatherAdapters.InternationalizedDomainsTest do
  # Feather.Session hands adapters envelope domains in lowercase ASCII
  # (Feather.Address); domains written in configuration or in headers may
  # be Unicode, and must still match.
  use ExUnit.Case, async: true

  alias FeatherAdapters.Access.RelayControl
  alias FeatherAdapters.Routing.ByDomain

  @ascii "xn--e1afmkfd.xn--p1ai"

  defmodule Capture do
    @moduledoc false
    @behaviour FeatherAdapters.Adapter
    @impl true
    def init_session(opts), do: Map.new(opts)
    @impl true
    def deliver(_raw, meta, state) do
      send(self(), {:delivered, state.tag, meta.to})
      {:ok, meta, state}
    end
  end

  test "RelayControl: a Unicode local domain matches its ASCII form, in any case" do
    state = RelayControl.init_session(local_domains: ["Пример.РФ"])
    assert {:ok, _, _} = RelayControl.rcpt("иван@#{@ascii}", %{ip: {203, 0, 113, 1}}, state)

    assert {:halt, {:relay_denied, _}, _} =
             RelayControl.rcpt("a@example.org", %{ip: {203, 0, 113, 1}}, state)
  end

  test "guards and sender validation: Unicode domains and addresses" do
    alias FeatherAdapters.Access.BackscatterGuard.{FileList, StaticList}
    alias FeatherAdapters.Access.SenderValidation.{MatchLocalpart, SenderLoginMap, StaticMap}

    path = Path.join(System.tmp_dir!(), "idn_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm(path) end)

    File.write!(path, "anna\n")
    list = [path: path, domains: ["пример.рф"]]
    assert FileList.valid_recipient?("anna@#{@ascii}", list)
    refute FileList.valid_recipient?("nobody@#{@ascii}", list)

    anna = "anna@#{@ascii}"
    assert StaticList.valid_recipient?(anna, users: ["Anna@Пример.рф"])
    refute StaticList.valid_recipient?("nobody@#{@ascii}", users: ["Anna@Пример.рф"])

    assert MatchLocalpart.authorized_sender?(anna, "anna", domains: ["Пример.рф"]) == true
    senders = %{"anna" => ["Anna@пример.рф"]}
    assert StaticMap.authorized_sender?(anna, "anna", senders: senders) == true

    for entry <- ["Anna@пример.рф anna\n", "@пример.рф anna\n"] do
      File.write!(path, entry)
      assert SenderLoginMap.authorized_sender?(anna, "anna", path: path) == true
      assert SenderLoginMap.authorized_sender?(anna, "eve", path: path) == false
    end
  end

  test "From in Unicode (RFC 6532)" do
    assert Feather.DMARC.from_domain("From: <иван@Пример.рф>\r\n\r\n") == {:ok, @ascii}
    assert Feather.DMARC.from_domain("From: <a@😀.com>\r\n\r\n") == {:error, :bad_from}
  end

  test "ByDomain: Unicode route keys" do
    state =
      ByDomain.init_session(
        routes: %{"пример.рф" => {Capture, tag: :idn}, :default => {Capture, tag: :other}}
      )

    to = ["a@#{@ascii}", "c@example.org"]
    assert {:ok, _, _} = ByDomain.deliver("Subject: x\r\n\r\nx\r\n", %{from: "", to: to}, state)
    assert_received {:delivered, :idn, ["a@xn--e1afmkfd.xn--p1ai"]}
    assert_received {:delivered, :other, ["c@example.org"]}
  end

  test "DMARC alignment compares domains whichever spelling each uses" do
    assert Feather.DMARC.aligned?("mail.#{@ascii}", "пример.рф", :relaxed)
    refute Feather.DMARC.aligned?("mail.#{@ascii}", "пример.рф", :strict)
    assert Feather.DMARC.aligned?(@ascii, "ПРИМЕР.рф", :strict)
  end
end
