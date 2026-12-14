defmodule FeatherAdapters.Delivery.RemoteSMTPUTF8Test do
  use ExUnit.Case, async: true

  alias FeatherAdapters.Delivery.Remote

  # A line-based fake server, so the test sees the exact MAIL command.
  # It offers SMTPUTF8 only when `utf8?` is true.
  defp start_server(utf8?) do
    test = self()
    {:ok, listen} = :gen_tcp.listen(0, [:binary, packet: :line, active: false, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    spawn_link(fn ->
      {:ok, socket} = :gen_tcp.accept(listen)
      :gen_tcp.send(socket, "220 mock.test ESMTP\r\n")
      serve(socket, test, utf8?)
    end)

    port
  end

  defp serve(socket, test, utf8?) do
    case :gen_tcp.recv(socket, 0, 5_000) do
      {:ok, line} ->
        send(test, {:line, line})

        case line |> String.slice(0, 4) |> String.upcase() do
          "EHLO" ->
            # gen_smtp parses AUTH=LOGIN to an empty list.
            exts = ["8BITMIME", "AUTH=LOGIN"] ++ if utf8?, do: ["SMTPUTF8"], else: []
            lines = ["mock.test" | exts]
            {init, [last]} = Enum.split(lines, -1)
            :gen_tcp.send(socket, Enum.map(init, &"250-#{&1}\r\n") ++ ["250 #{last}\r\n"])

          "DATA" ->
            :gen_tcp.send(socket, "354 go\r\n")
            read_data(socket)
            :gen_tcp.send(socket, "250 2.0.0 queued\r\n")

          "QUIT" ->
            :gen_tcp.send(socket, "221 bye\r\n")
            :gen_tcp.close(socket)
            throw(:done)

          _ ->
            :gen_tcp.send(socket, "250 2.0.0 ok\r\n")
        end

        serve(socket, test, utf8?)

      {:error, _} ->
        :ok
    end
  catch
    :done -> :ok
  end

  defp read_data(socket) do
    case :gen_tcp.recv(socket, 0, 5_000) do
      {:ok, ".\r\n"} -> :ok
      {:ok, _} -> read_data(socket)
    end
  end

  defp send_via(port, from, rcpts, message, opts \\ []) do
    options = [relay: ~c"127.0.0.1", port: port, tls: :never, auth: :never, hostname: "mta.test"]
    Remote.send({from, rcpts, message}, options, opts)
  end

  defp lines(acc \\ []) do
    receive do
      {:line, line} -> lines([String.trim_trailing(line) | acc])
    after
      200 -> Enum.reverse(acc)
    end
  end

  defp mail_line do
    receive do
      {:line, "MAIL" <> _ = line} -> String.trim_trailing(line)
      {:line, _} -> mail_line()
    after
      1_000 -> flunk("no MAIL command")
    end
  end

  @ascii "From: a@xn--e1afmkfd.xn--p1ai\r\nSubject: hi\r\n\r\nПривет\r\n"

  test "ASCII envelope and headers: no SMTPUTF8, even with a UTF-8 body" do
    port = start_server(false)
    assert :ok = send_via(port, "a@xn--e1afmkfd.xn--p1ai", ["b@example.com"], @ascii)
    assert mail_line() == "MAIL FROM:<a@xn--e1afmkfd.xn--p1ai>"
  end

  test "a UTF-8 local part is sent with the SMTPUTF8 parameter" do
    port = start_server(true)
    assert :ok = send_via(port, "иван@xn--e1afmkfd.xn--p1ai", ["b@example.com"], @ascii)
    assert mail_line() == "MAIL FROM:<иван@xn--e1afmkfd.xn--p1ai> SMTPUTF8"
  end

  test "without SMTPUTF8, non-ASCII headers go as they are" do
    for subject <- ["Привет", <<"caf", 0xE9>>] do
      port = start_server(false)
      message = "From: a@example.com\r\nSubject: " <> subject <> "\r\n\r\nhi\r\n"
      assert :ok = send_via(port, "a@example.com", ["b@example.com"], message)
      assert mail_line() == "MAIL FROM:<a@example.com>"
    end
  end

  test "Latin-1 headers are not UTF-8 mail" do
    port = start_server(true)
    message = <<"From: a@example.com\r\nSubject: caf", 0xE9, "\r\n\r\nhi\r\n">>

    assert :ok =
             send_via(port, "a@example.com", ["b@example.com"], message, smtputf8_headers: true)

    assert mail_line() == "MAIL FROM:<a@example.com>"
  end

  test "UTF-8 headers alone add SMTPUTF8 only with :smtputf8_headers" do
    message = "From: a@example.com\r\nSubject: Привет\r\n\r\nhi\r\n"

    port = start_server(true)
    assert :ok = send_via(port, "a@example.com", ["b@example.com"], message)
    assert mail_line() == "MAIL FROM:<a@example.com>"

    port = start_server(true)

    assert :ok =
             send_via(port, "a@example.com", ["b@example.com"], message, smtputf8_headers: true)

    assert mail_line() == "MAIL FROM:<a@example.com> SMTPUTF8"
  end

  test "without SMTPUTF8, only the recipients with a non-ASCII address fail" do
    port = start_server(false)
    rcpts = ["bob@corp.test", "иван@corp.test", "carol@other.test"]

    assert {:failed_recipients, [{"иван@corp.test", reason}]} =
             send_via(port, "a@sender.test", rcpts, "Subject: hi\r\n\r\nhi\r\n")

    assert Remote.permanent?(reason)
    assert Remote.format_error(reason) =~ ~r/^553 5\.6\.7 /

    sent = lines()
    assert "MAIL FROM:<a@sender.test>" in sent
    assert "RCPT TO:<bob@corp.test>" in sent
    assert "RCPT TO:<carol@other.test>" in sent
    assert "DATA" in sent
    refute Enum.any?(sent, &String.contains?(&1, "иван"))
  end

  test "a server without SMTPUTF8 gets nothing: permanent 5.6.7 (RFC 6531 §3.2)" do
    port = start_server(false)

    assert {:error, reason} =
             send_via(port, "a@example.com", ["иван@example.com"], "Subject: hi\r\n\r\nhi\r\n")

    assert Remote.permanent?(reason)
    assert Remote.format_error(reason) =~ ~r/^553 5\.6\.7 Remote server 127\.0\.0\.1 /
    refute_received {:line, "MAIL" <> _}
  end
end
