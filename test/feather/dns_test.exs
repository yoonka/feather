defmodule Feather.DNSTest do
  # Feather.Storage is a single named table.
  use ExUnit.Case, async: false

  alias Feather.DNS

  setup do
    start_supervised!(Feather.Storage)
    test = self()

    # Answers from the map, counting queries.
    resolver = fn answers ->
      fn name, type, _timeout ->
        send(test, {:query, name, type})
        Map.fetch!(answers, {name, type})
      end
    end

    {:ok, resolver: resolver}
  end

  defp queries(name, type) do
    receive_all = fn f, n ->
      receive do
        {:query, ^name, ^type} -> f.(f, n + 1)
      after
        0 -> n
      end
    end

    receive_all.(receive_all, 0)
  end

  test "a positive answer is cached, under any spelling of the name", %{resolver: r} do
    r = r.(%{{"example.com", :mx} => {:ok, [{10, "mx.example.com"}], 300}})

    assert DNS.lookup("example.com", :mx, resolver: r) == {:ok, [{10, "mx.example.com"}]}
    assert DNS.lookup("Example.COM.", :mx, resolver: r) == {:ok, [{10, "mx.example.com"}]}
    assert queries("example.com", :mx) == 1
  end

  test "NXDOMAIN and NODATA are cached (RFC 2308)", %{resolver: r} do
    r = r.(%{{"gone.test", :mx} => {:nxdomain, 900}, {"empty.test", :mx} => {:ok, [], 900}})

    for _ <- 1..2 do
      assert DNS.lookup("gone.test", :mx, resolver: r) == {:error, :nxdomain}
      assert DNS.lookup("empty.test", :mx, resolver: r) == {:ok, []}
    end

    assert queries("gone.test", :mx) == 1
    assert queries("empty.test", :mx) == 1
  end

  test "negative answers without an SOA, and failures, are not cached", %{resolver: r} do
    r = r.(%{{"no-soa.test", :mx} => {:nxdomain, nil}, {"down.test", :mx} => {:error, :timeout}})

    for _ <- 1..2 do
      assert DNS.lookup("no-soa.test", :mx, resolver: r) == {:error, :nxdomain}
      assert DNS.lookup("down.test", :mx, resolver: r) == {:error, :timeout}
    end

    assert queries("no-soa.test", :mx) == 2
    assert queries("down.test", :mx) == 2
  end

  test "TTLs are capped; a zero TTL is not cached", %{resolver: r} do
    r =
      r.(%{
        {"long.test", :a} => {:ok, [{192, 0, 2, 1}], 10_000_000},
        {"zero.test", :a} => {:ok, [{192, 0, 2, 2}], 0}
      })

    DNS.lookup("long.test", :a, resolver: r, max_ttl: 60)
    DNS.lookup("zero.test", :a, resolver: r)
    DNS.lookup("zero.test", :a, resolver: r)

    assert queries("zero.test", :a) == 2
    assert Feather.Storage.exists?("dns:a:long.test")
  end

  test "a name DNS cannot hold does not exist, and is not queried" do
    resolver = fn _, _, _ -> flunk("queried") end
    long = String.duplicate("a", 64)

    for name <- [
          "x.a..example.com",
          long <> ".example.com",
          ".example.com",
          "",
          "пример.рф",
          "a b.test",
          "a\\.b.example.com",
          "example.com\\",
          Enum.map_join(1..60, ".", fn _ -> "label" end)
        ] do
      assert DNS.lookup(name, :mx, resolver: resolver) == {:error, :nxdomain}, name
    end

    # The default resolver too: these raised in :inet_res. In the second,
    # every dot is escaped, which makes one label of 79 octets.
    escaped = Enum.map_join(1..40, "\\.", fn _ -> "a" end) <> ".example.com"
    assert DNS.lookup("x.a..example.com", :mx) == {:error, :nxdomain}
    assert DNS.lookup(escaped, :mx) == {:error, :nxdomain}
  end

  test "nothing is stored once the storage is full", %{resolver: r} do
    r = r.(%{{"late.test", :a} => {:ok, [{192, 0, 2, 1}], 300}})
    for n <- 1..50_000, do: Feather.Storage.put("fill:#{n}", true)
    for _ <- 1..2, do: DNS.lookup("late.test", :a, resolver: r)
    assert queries("late.test", :a) == 2
  end

  test "a very large answer is not stored", %{resolver: r} do
    r = r.(%{{"big.test", :txt} => {:ok, [String.duplicate("x", 10_000)], 300}})
    for _ <- 1..2, do: assert({:ok, [_]} = DNS.lookup("big.test", :txt, resolver: r))
    assert queries("big.test", :txt) == 2
  end

  test "cache: false always queries", %{resolver: r} do
    r = r.(%{{"x.test", :a} => {:ok, [{192, 0, 2, 1}], 300}})
    DNS.lookup("x.test", :a, resolver: r, cache: false)
    DNS.lookup("x.test", :a, resolver: r, cache: false)
    assert queries("x.test", :a) == 2
  end

  describe "addresses/2" do
    test "IPv4 first, then IPv6", %{resolver: r} do
      r =
        r.(%{
          {"mx.test", :a} => {:ok, [{192, 0, 2, 1}], 300},
          {"mx.test", :aaaa} => {:ok, [{8193, 3512, 0, 0, 0, 0, 0, 1}], 300}
        })

      assert DNS.addresses("mx.test", resolver: r) ==
               {:ok, [{192, 0, 2, 1}, {8193, 3512, 0, 0, 0, 0, 0, 1}]}
    end

    test "IPv6 only, NXDOMAIN, and a failed family that hides nothing", %{resolver: r} do
      r =
        r.(%{
          {"v6.test", :a} => {:ok, [], 300},
          {"v6.test", :aaaa} => {:ok, [{8193, 3512, 0, 0, 0, 0, 0, 1}], 300},
          {"gone.test", :a} => {:nxdomain, 300},
          {"gone.test", :aaaa} => {:nxdomain, 300},
          {"half.test", :a} => {:ok, [{192, 0, 2, 9}], 300},
          {"half.test", :aaaa} => {:error, :timeout},
          {"down.test", :a} => {:ok, [], 300},
          {"down.test", :aaaa} => {:error, :timeout}
        })

      assert DNS.addresses("v6.test", resolver: r) == {:ok, [{8193, 3512, 0, 0, 0, 0, 0, 1}]}
      assert DNS.addresses("gone.test", resolver: r) == {:error, :nxdomain}
      assert DNS.addresses("half.test", resolver: r) == {:ok, [{192, 0, 2, 9}]}
      assert DNS.addresses("down.test", resolver: r) == {:error, :timeout}
    end
  end
end
