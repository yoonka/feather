defmodule FeatherAdapters.Access.DomainAccessTest do
  # RFC 5321 §2.4 (domains are case-insensitive) and §4.5.1 (<Postmaster>
  # without a domain must be accepted) in the access adapters that look at
  # an address's domain.
  use ExUnit.Case, async: true

  alias FeatherAdapters.Access.{RelayControl, SenderDomainValidator, SimpleAccess}

  @meta %{ip: {203, 0, 113, 7}}

  describe "RelayControl" do
    setup do
      %{state: RelayControl.init_session(local_domains: ["Example.com"])}
    end

    test "a local domain matches in any case", %{state: state} do
      for rcpt <- ["a@example.com", "a@EXAMPLE.COM", "a@Example.Com"] do
        assert {:ok, _, _} = RelayControl.rcpt(rcpt, @meta, state), rcpt
      end
    end

    test "another domain is still refused", %{state: state} do
      assert {:halt, {:relay_denied, "a@example.org"}, _} =
               RelayControl.rcpt("a@example.org", @meta, state)
    end

    test "<Postmaster> without a domain is accepted, in any case", %{state: state} do
      for rcpt <- ["postmaster", "Postmaster", "POSTMASTER"] do
        assert {:ok, _, _} = RelayControl.rcpt(rcpt, @meta, state), rcpt
      end
    end

    test "only the postmaster goes without a domain", %{state: state} do
      assert {:halt, {:relay_denied, "abuse"}, _} = RelayControl.rcpt("abuse", @meta, state)
    end
  end

  describe "SenderDomainValidator" do
    setup do
      %{state: SenderDomainValidator.init_session(allowed_domains: ["Example.com"])}
    end

    test "an allowed domain matches in any case", %{state: state} do
      for from <- ["a@example.com", "a@EXAMPLE.COM"] do
        assert {:ok, _, _} = SenderDomainValidator.mail(from, @meta, state), from
      end
    end

    test "another domain is still refused", %{state: state} do
      assert {:halt, {:sender_not_authorized, "a@example.org"}, _} =
               SenderDomainValidator.mail("a@example.org", @meta, state)
    end
  end

  describe "SimpleAccess" do
    setup do
      %{state: SimpleAccess.init_session(allowed: [~r/@example\.com$/])}
    end

    test "<Postmaster> without a domain is accepted whatever the patterns", %{state: state} do
      for rcpt <- ["postmaster", "Postmaster"] do
        assert {:ok, _, _} = SimpleAccess.rcpt(rcpt, @meta, state), rcpt
      end
    end

    test "other recipients still need a pattern", %{state: state} do
      assert {:ok, _, _} = SimpleAccess.rcpt("a@example.com", @meta, state)
      assert {:halt, {:user_not_allowed, "abuse"}, _} = SimpleAccess.rcpt("abuse", @meta, state)
    end
  end
end
