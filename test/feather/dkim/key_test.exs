defmodule Feather.DKIM.KeyTest do
  use ExUnit.Case, async: true

  alias Feather.DKIM.Key

  # RFC 8463 Appendix A keys.
  @ed25519_seed "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
  @ed25519_p "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="

  @rsa_pem """
  -----BEGIN RSA PRIVATE KEY-----
  MIICXQIBAAKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQi
  Y/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqM
  KrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB
  AoGAH0cxOhFZDgzXWhDhnAJDw5s4roOXN4OhjiXa8W7Y3rhX3FJqmJSPuC8N9vQm
  6SVbaLAE4SG5mLMueHlh4KXffEpuLEiNp9Ss3O4YfLiQpbRqE7Tm5SxKjvvQoZZe
  zHorimOaChRL2it47iuWxzxSiRMv4c+j70GiWdxXnxe4UoECQQDzJB/0U58W7RZy
  6enGVj2kWF732CoWFZWzi1FicudrBFoy63QwcowpoCazKtvZGMNlPWnC7x/6o8Gc
  uSe0ga2xAkEA8C7PipPm1/1fTRQvj1o/dDmZp243044ZNyxjg+/OPN0oWCbXIGxy
  WvmZbXriOWoSALJTjExEgraHEgnXssuk7QJBALl5ICsYMu6hMxO73gnfNayNgPxd
  WFV6Z7ULnKyV7HSVYF0hgYOHjeYe9gaMtiJYoo0zGN+L3AAtNP9huqkWlzECQE1a
  licIeVlo1e+qJ6Mgqr0Q7Aa7falZ448ccbSFYEPD6oFxiOl9Y9se9iYHZKKfIcst
  o7DUw1/hz2Ck4N5JrgUCQQCyKveNvjzkkd8HjYs0SwM0fPjK16//5qDZ2UiDGnOe
  uEzxBDAr518Z8VFbR41in3W4Y3yCDgQlLlcETrS+zYcL
  -----END RSA PRIVATE KEY-----
  """
  @rsa_p "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB"

  describe "private keys" do
    test "loads a PKCS#1 RSA key and derives the RFC 8463 public record" do
      assert {:ok, {:rsa, _} = key} = Key.load_private(@rsa_pem)
      assert Key.record(key) == "v=DKIM1; k=rsa; p=" <> @rsa_p
    end

    test "loads a PKCS#8 RSA key" do
      {:ok, {:rsa, rsa}} = Key.load_private(@rsa_pem)
      pem = :public_key.pem_encode([:public_key.pem_entry_encode(:PrivateKeyInfo, rsa)])

      assert {:ok, {:rsa, ^rsa}} = Key.load_private(pem)
    end

    test "builds an Ed25519 key from its seed and derives the RFC 8463 public record" do
      assert {:ok, key} = @ed25519_seed |> Base.decode64!() |> Key.ed25519_private()
      assert Key.record(key) == "v=DKIM1; k=ed25519; p=" <> @ed25519_p
    end

    test "loads a PKCS#8 Ed25519 key" do
      ec = :public_key.generate_key({:namedCurve, :ed25519})
      pem = :public_key.pem_encode([:public_key.pem_entry_encode(:PrivateKeyInfo, ec)])

      assert {:ok, {:ed25519, seed}} = Key.load_private(pem)
      assert byte_size(seed) == 32
    end

    test "rejects text that is not a key" do
      assert Key.load_private("not a key") == {:error, :invalid_key}
      assert Key.ed25519_private(<<1, 2, 3>>) == {:error, :invalid_key}
    end
  end

  describe "parse_record/1" do
    test "RSA and Ed25519 records" do
      assert {:ok, %Key{type: :rsa, flags: [], hashes: nil}} =
               Key.parse_record("v=DKIM1; k=rsa; p=" <> @rsa_p)

      assert {:ok, %Key{type: :ed25519}} =
               Key.parse_record("v=DKIM1; k=ed25519; p=" <> @ed25519_p)
    end

    test "k= defaults to rsa and a bare PKCS#1 key is accepted" do
      {:ok, {:rsa, rsa}} = Key.load_private(@rsa_pem)
      pkcs1 = :public_key.der_encode(:RSAPublicKey, {:RSAPublicKey, elem(rsa, 2), elem(rsa, 3)})

      assert {:ok, %Key{type: :rsa}} = Key.parse_record("p=" <> Base.encode64(pkcs1))
    end

    test "flags, hashes and services" do
      assert {:ok, key} =
               Key.parse_record("v=DKIM1; t=y:s; h=sha256; s=email; p=" <> @rsa_p)

      assert key.flags == ["y", "s"]
      assert key.hashes == ["sha256"]
      assert Key.usable?(key, :rsa_sha256)
      refute Key.usable?(key, :ed25519_sha256)

      {:ok, sha1_only} = Key.parse_record("h=sha1; p=" <> @rsa_p)
      refute Key.usable?(sha1_only, :rsa_sha256)
    end

    test "errors" do
      assert Key.parse_record("v=DKIM1; p=") == {:error, :key_revoked}
      assert Key.parse_record("v=DKIM2; p=" <> @rsa_p) == {:error, :key_syntax}
      # An empty tag (";;") is not a tag-spec (RFC 6376 §3.2).
      assert Key.parse_record("v=DKIM1;; p=" <> @rsa_p) == {:error, :key_syntax}
      assert Key.parse_record("v=DKIM1; k=rsa") == {:error, :key_syntax}
      assert Key.parse_record("v=DKIM1; p=!!!") == {:error, :key_syntax}
      assert Key.parse_record("k=dsa; p=" <> @rsa_p) == {:error, :unsupported_key_type}
      assert Key.parse_record("k=ed25519; p=" <> @rsa_p) == {:error, :key_syntax}
    end

    test "RSA keys under 1024 bits are refused (RFC 8301)" do
      rsa = :public_key.generate_key({:rsa, 512, 65_537})
      short = Key.record({:rsa, rsa})

      assert Key.parse_record(short) == {:error, :key_too_short}
    end
  end

  test "v= must come first" do
    assert {:ok, _} = Key.parse_record(" v = DKIM1; p=" <> @rsa_p)
    assert Key.parse_record("k=rsa; v=DKIM1; p=" <> @rsa_p) == {:error, :key_syntax}
  end

  describe "fetch/3" do
    test "looks nothing up past the :deadline" do
      opts = [
        resolver: fn _ -> flunk("queried") end,
        deadline: System.monotonic_time(:millisecond) - 1
      ]

      assert Key.fetch("example.com", "sel", opts) == {:error, :temperror}
    end

    test "uses the resolver and the first record that parses" do
      resolver = fn
        "sel._domainkey.example.com" -> {:ok, ["garbage", "v=DKIM1; p=" <> @rsa_p]}
      end

      assert {:ok, %Key{type: :rsa}} = Key.fetch("Example.COM", "sel", resolver: resolver)
    end

    test "passes resolver errors through" do
      assert Key.fetch("example.com", "sel", resolver: fn _ -> {:error, :no_key} end) ==
               {:error, :no_key}

      assert Key.fetch("example.com", "sel", resolver: fn _ -> {:ok, []} end) ==
               {:error, :no_key}

      assert Key.fetch("example.com", "sel", resolver: fn _ -> {:error, :temperror} end) ==
               {:error, :temperror}
    end

    test "refuses names that are not DNS names" do
      assert Key.fetch("example.com", "a b", resolver: fn _ -> flunk("queried") end) ==
               {:error, :bad_selector}

      assert Key.fetch("example.com", "x\r\nInjected", resolver: fn _ -> flunk("queried") end) ==
               {:error, :bad_selector}
    end
  end
end

defmodule Feather.DKIM.KeyCacheTest do
  # Feather.Storage is a single named table, shared with Feather.DNSTest.
  use ExUnit.Case, async: false

  alias Feather.DKIM.Key

  setup do
    start_supervised!(Feather.Storage)
    :ok
  end

  test "past the :deadline, a key still comes from the cache" do
    {:rsa, private} = {:rsa, :public_key.generate_key({:rsa, 1024, 65_537})}
    record = Key.record({:rsa, private})
    Feather.Storage.put("dns:txt:sel._domainkey.cached.example", {:ok, [record]}, ttl: 60)
    past = System.monotonic_time(:millisecond) - 1

    assert {:ok, %Key{type: :rsa}} = Key.fetch("cached.example", "sel", deadline: past)
    # Not cached: nothing is sent, and the key is unavailable.
    assert Key.fetch("uncached.example", "sel", deadline: past) == {:error, :temperror}
  end
end
