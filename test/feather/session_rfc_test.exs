defmodule Feather.SessionRFCTest do
  # Drives Feather.Session through gen_smtp's listener over a real TCP
  # socket: the replies, the extensions and the message bytes a client
  # sees. Not async: the listener, the pipeline and the :smtp_server config
  # are global.
  use ExUnit.Case, async: false

  alias FeatherAdapters.Access.{RelayControl, SenderDomainValidator}
  alias FeatherAdapters.Delivery.SMTPForward

  defmodule Recorder do
    def init_session(opts), do: %{test_pid: Keyword.fetch!(opts, :test_pid)}

    def data(message, meta, state) do
      send(state.test_pid, {:data, message})
      {:ok, meta, state}
    end

    def deliver(message, meta, state) do
      send(state.test_pid, {:deliver, message})
      {:ok, meta, state}
    end
  end

  setup do
    start_supervised!({Task.Supervisor, name: Feather.DeliverySupervisor})
    start_supervised!(Feather.PipelineManager)
    previous = Application.get_env(:feather, :smtp_server)

    on_exit(fn ->
      if previous,
        do: Application.put_env(:feather, :smtp_server, previous),
        else: Application.delete_env(:feather, :smtp_server)
    end)

    :ok
  end

  describe "EHLO" do
    test "doesn't advertise ENHANCEDSTATUSCODES, which gen_smtp's replies don't meet" do
      {sock, ehlo} = start_server([{Recorder, test_pid: self()}])

      refute ehlo =~ "ENHANCEDSTATUSCODES"
      assert ehlo =~ "250-SIZE 4096"
      assert ehlo =~ "PIPELINING"
      assert ehlo =~ "8BITMIME"
      assert cmd(sock, "NOOP") =~ "250"
    end
  end

  describe "the message's last CRLF (RFC 5321 §4.1.1.4)" do
    test "adapters get the message with its last CRLF" do
      {sock, _} = start_server([{Recorder, test_pid: self()}])
      send_message(sock, "Subject: x\r\n\r\nhello\r\n")

      assert_receive {:data, data}
      assert_receive {:deliver, delivered}
      assert String.ends_with?(data, "\r\n\r\nhello\r\n")
      assert delivered == data
    end

    test "a message that ends in an empty line keeps it" do
      {sock, _} = start_server([{Recorder, test_pid: self()}])
      send_message(sock, "Subject: x\r\n\r\nhello\r\n\r\n")

      assert_receive {:deliver, delivered}
      assert String.ends_with?(delivered, "\r\n\r\nhello\r\n\r\n")
    end

    test "SMTPForward sends the client's lines unchanged, with no empty line added" do
      {fake_port, wire} = fake_smtp_server()

      {sock, _} =
        start_server([{SMTPForward, server: "127.0.0.1", port: fake_port, tls: :never}])

      send_message(sock, "Subject: x\r\n\r\nhello\r\n")

      assert_receive {^wire, data}, 5_000
      assert String.ends_with?(data, "\r\n\r\nhello\r\n.\r\n")
    end
  end

  describe "RelayControl and SenderDomainValidator over SMTP" do
    test "<Postmaster> without a domain and a local domain in capitals are accepted" do
      {sock, _} =
        start_server([
          {RelayControl, local_domains: ["mta.test"]},
          {Recorder, test_pid: self()}
        ])

      assert cmd(sock, "MAIL FROM:<a@client.test>") =~ "250"
      assert cmd(sock, "RCPT TO:<Postmaster>") =~ "250"
      assert cmd(sock, "RCPT TO:<b@MTA.TEST>") =~ "250"
      assert cmd(sock, "RCPT TO:<c@elsewhere.test>") =~ "550 5.7.1"
    end

    test "an allowed sender domain in capitals is accepted" do
      {sock, _} =
        start_server([
          {SenderDomainValidator, allowed_domains: ["client.test"]},
          {Recorder, test_pid: self()}
        ])

      assert cmd(sock, "MAIL FROM:<a@CLIENT.TEST>") =~ "250"
    end
  end

  # ---- helpers ----------------------------------------------------------

  defp start_server(pipeline) do
    Feather.PipelineManager.update_pipeline(pipeline)
    port = free_port()
    name = :"session_rfc_test_#{System.unique_integer([:positive])}"

    options = [
      name: "Feather RFC Test",
      port: port,
      address: {127, 0, 0, 1},
      domain: "mta.test",
      sessionoptions: [max_size: 4_096, callbackoptions: []]
    ]

    Application.put_env(:feather, :smtp_server, options)
    {:ok, _} = :gen_smtp_server.start(name, Feather.Session, options)
    on_exit(fn -> :gen_smtp_server.stop(name) end)

    sock = connect(port)
    ehlo = cmd(sock, "EHLO client.test")
    assert ehlo =~ "250 "
    {sock, ehlo}
  end

  defp send_message(sock, message) do
    assert cmd(sock, "MAIL FROM:<a@client.test>") =~ "250"
    assert cmd(sock, "RCPT TO:<b@mta.test>") =~ "250"
    assert cmd(sock, "DATA") =~ "354"
    assert raw_reply(sock, message <> ".\r\n") =~ "250"
  end

  # An SMTP server that accepts one message and sends the test process its
  # DATA section as it came over the wire, end marker included.
  defp fake_smtp_server do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, packet: :line, active: false, reuseaddr: true])
    {:ok, port} = :inet.port(listen)
    test = self()
    ref = make_ref()

    pid =
      spawn_link(fn ->
        {:ok, s} = :gen_tcp.accept(listen)
        :gen_tcp.send(s, "220 fake.test ESMTP\r\n")
        fake_session(s, test, ref)
      end)

    on_exit(fn -> Process.exit(pid, :kill) end)
    {port, ref}
  end

  defp fake_session(s, test, ref) do
    case :gen_tcp.recv(s, 0, 5_000) do
      {:ok, "EHLO" <> _} ->
        :gen_tcp.send(s, "250-fake.test\r\n250 8BITMIME\r\n")
        fake_session(s, test, ref)

      {:ok, "DATA" <> _} ->
        :gen_tcp.send(s, "354 go ahead\r\n")
        send(test, {ref, fake_data(s, "")})
        :gen_tcp.send(s, "250 2.0.0 queued\r\n")
        fake_session(s, test, ref)

      {:ok, "QUIT" <> _} ->
        :gen_tcp.send(s, "221 2.0.0 bye\r\n")

      {:ok, _} ->
        :gen_tcp.send(s, "250 2.0.0 ok\r\n")
        fake_session(s, test, ref)

      {:error, _} ->
        :ok
    end
  end

  defp fake_data(s, acc) do
    {:ok, line} = :gen_tcp.recv(s, 0, 5_000)
    if line == ".\r\n", do: acc <> line, else: fake_data(s, acc <> line)
  end

  defp connect(port) do
    {:ok, sock} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false, packet: :line])
    assert read_reply(sock) =~ "220"
    sock
  end

  defp cmd(sock, line), do: raw_reply(sock, line <> "\r\n")

  defp raw_reply(sock, bytes) do
    :ok = :gen_tcp.send(sock, bytes)
    read_reply(sock)
  end

  # Reads one (possibly multi-line) reply.
  defp read_reply(sock, acc \\ "") do
    case :gen_tcp.recv(sock, 0, 3_000) do
      {:ok, <<_::binary-size(3), "-", _::binary>> = line} -> read_reply(sock, acc <> line)
      {:ok, line} -> acc <> line
      {:error, reason} -> flunk("no reply (#{inspect(reason)}) after #{inspect(acc)}")
    end
  end

  defp free_port do
    {:ok, s} = :gen_tcp.listen(0, [])
    {:ok, port} = :inet.port(s)
    :gen_tcp.close(s)
    port
  end
end
