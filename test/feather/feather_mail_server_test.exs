defmodule Feather.FeatherMailServerTest do
  use ExUnit.Case, async: true

  alias Feather.FeatherMailServer

  @tls_options [keyfile: "/k.pem", certfile: "/c.pem", verify: :verify_none]

  describe "listener_options/1" do
    test "a protocol: :tcp listener is left as configured" do
      options = [port: 587, protocol: :tcp, sessionoptions: [tls: :always, tls_options: @tls_options]]
      assert FeatherMailServer.listener_options(options) == options
    end

    test "a protocol: :ssl listener gets the session's tls_options" do
      options = [port: 465, protocol: :ssl, sessionoptions: [tls_options: @tls_options]]

      assert %{socket_opts: socket_opts} =
               FeatherMailServer.listener_options(options)[:ranch_opts]

      assert socket_opts == @tls_options
    end

    test "socket_opts already set win, other ranch options are kept" do
      options = [
        port: 465,
        protocol: :ssl,
        ranch_opts: %{num_acceptors: 4, socket_opts: [:inet6, certfile: "/other.pem"]},
        sessionoptions: [tls_options: @tls_options]
      ]

      ranch_opts = FeatherMailServer.listener_options(options)[:ranch_opts]
      assert ranch_opts.num_acceptors == 4

      assert ranch_opts.socket_opts ==
               [{:keyfile, "/k.pem"}, {:verify, :verify_none}, :inet6, {:certfile, "/other.pem"}]
    end

    test "a protocol: :ssl listener without tls_options gets no extra options" do
      options = [port: 465, protocol: :ssl]
      assert FeatherMailServer.listener_options(options)[:ranch_opts] == %{socket_opts: []}
    end
  end
end
