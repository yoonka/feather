defmodule Feather.SessionTest do
  use ExUnit.Case, async: true

  alias Feather.Session

  setup do
    # handle_DATA delivers asynchronously under this supervisor, and init/4
    # reads the pipeline from this manager. Started per test and stopped
    # before the next one starts: one linked to an earlier test could still
    # be shutting down, and a call to it then exits.
    start_supervised!({Task.Supervisor, name: Feather.DeliverySupervisor})
    start_supervised!(Feather.PipelineManager)
    :ok
  end

  # init/4 runs in the session process, thus the deadline timer sends to the
  # test process here.
  defp init_session(session_options) do
    previous = Application.get_env(:feather, :smtp_server)

    Application.put_env(:feather, :smtp_server,
      name: "Feather Test",
      sessionoptions: session_options
    )

    on_exit(fn ->
      if previous do
        Application.put_env(:feather, :smtp_server, previous)
      else
        Application.delete_env(:feather, :smtp_server)
      end
    end)

    Session.init("mta.test", 1, {127, 0, 0, 1}, [])
  end

  # Minimal session state with an empty pipeline. With no adapters, the
  # phase callbacks (step/3) simply succeed, so these tests exercise the
  # protocol-sequencing logic in Session itself without a socket.
  defp new_state(overrides \\ %{}) do
    Map.merge(
      %{
        hostname: "mta.test",
        pipeline: [],
        meta: %{ip: {127, 0, 0, 1}},
        opts: %{},
        mail_from?: false
      },
      overrides
    )
  end

  describe "RCPT command ordering (RFC 5321 §4.3.2)" do
    test "RCPT before MAIL FROM is rejected with 503" do
      assert {:error, reply, _state} =
               Session.handle_RCPT("testing@mta.test", new_state())

      assert reply =~ "503"
      assert reply =~ "MAIL"
    end

    test "RCPT after a successful MAIL FROM is accepted" do
      assert {:ok, state} = Session.handle_MAIL("sender@mta.test", new_state())
      assert state.mail_from?

      assert {:ok, _state} = Session.handle_RCPT("rcpt@mta.test", state)
    end

    test "RSET clears the MAIL FROM marker so a following RCPT is rejected" do
      {:ok, state} = Session.handle_MAIL("sender@mta.test", new_state())
      state = Session.handle_RSET(state)

      refute state.mail_from?
      assert {:error, reply, _state} = Session.handle_RCPT("rcpt@mta.test", state)
      assert reply =~ "503"
    end

    # gen_smtp stores what handle_RSET/1 and handle_STARTTLS/1 return as the
    # callback state as is. A wrapped {:ok, state} made the next callback
    # crash the session, e.g. on the command after a second RSET.
    test "RSET and STARTTLS return the bare state, so repeated calls keep working" do
      {:ok, state} = Session.handle_MAIL("sender@mta.test", new_state())

      state = state |> Session.handle_RSET() |> Session.handle_RSET()
      assert %{mail_from?: false} = state

      state = Session.handle_STARTTLS(state)
      assert %{tls_active: true} = state

      assert {:ok, %{mail_from?: true}} = Session.handle_MAIL("sender@mta.test", state)
    end

    test "marker is cleared after DATA so a new transaction must re-issue MAIL" do
      {:ok, state} = Session.handle_MAIL("sender@mta.test", new_state())

      {:ok, _reply, state} =
        Session.handle_DATA(
          "sender@mta.test",
          ["rcpt@mta.test"],
          "Subject: hi\r\n\r\nbody",
          state
        )

      refute state.mail_from?
      assert {:error, reply, _state} = Session.handle_RCPT("rcpt@mta.test", state)
      assert reply =~ "503"
    end

    test "a new EHLO clears the MAIL FROM marker (RFC 5321 §4.1.4)" do
      {:ok, state} = Session.handle_MAIL("sender@mta.test", new_state())
      {:ok, _exts, state} = Session.handle_EHLO("second.test", [], state)

      refute state.mail_from?
      assert {:error, reply, _state} = Session.handle_RCPT("rcpt@mta.test", state)
      assert reply =~ "503"
    end

    test "a new HELO clears the MAIL FROM marker (RFC 5321 §4.1.4)" do
      {:ok, state} = Session.handle_MAIL("sender@mta.test", new_state())
      {:ok, state} = Session.handle_HELO("second.test", state)

      refute state.mail_from?
      assert {:error, reply, _state} = Session.handle_RCPT("rcpt@mta.test", state)
      assert reply =~ "503"
    end
  end

  describe "EHLO extensions" do
    test "each keyword is advertised once, with Feather's value" do
      builtin = [{~c"SIZE", ~c"10485760"}, {~c"8BITMIME", true}, {~c"PIPELINING", true}]

      {:ok, exts, _state} =
        Session.handle_EHLO("client.test", builtin, new_state(%{opts: %{max_size: 1024}}))

      keywords = Enum.map(exts, fn {k, _} -> to_string(k) end)
      assert keywords == Enum.uniq(keywords)
      assert {~c"SIZE", ~c"1024"} in exts
    end
  end

  defmodule PasswordAuth do
    def auth(_credentials, meta, state), do: {:ok, meta, state}
  end

  defp ehlo_keywords(state) do
    {:ok, exts, state} = Session.handle_EHLO("client.test", [], state)
    {Enum.map(exts, fn {k, _} -> to_string(k) end), state}
  end

  defp auth_state(overrides) do
    new_state(Map.merge(%{pipeline: [{PasswordAuth, %{}}]}, overrides))
  end

  describe "TLS and AUTH (RFC 3207, RFC 4954)" do
    test "tls: :if_available offers STARTTLS, and AUTH only after it" do
      {keywords, state} = ehlo_keywords(auth_state(%{opts: %{tls: :if_available}}))
      assert "STARTTLS" in keywords
      refute "AUTH" in keywords
      # opportunistic: mail in clear text is still accepted (port 25)
      assert {:ok, _} = Session.handle_MAIL("sender@client.test", state)

      {keywords, _state} = ehlo_keywords(Session.handle_STARTTLS(state))
      assert "AUTH" in keywords
      refute "STARTTLS" in keywords
    end

    test "tls: :always on a clear text connection offers STARTTLS, not AUTH" do
      {keywords, _state} = ehlo_keywords(auth_state(%{opts: %{tls: :always}}))
      assert "STARTTLS" in keywords
      refute "AUTH" in keywords
    end

    test "tls: :always refuses MAIL until STARTTLS" do
      {_keywords, state} = ehlo_keywords(auth_state(%{opts: %{tls: :always}}))

      assert {:error, "530 5.7.0 Must issue a STARTTLS command first", state} =
               Session.handle_MAIL("sender@client.test", state)

      {keywords, state} = ehlo_keywords(Session.handle_STARTTLS(state))
      assert "AUTH" in keywords
      assert {:ok, %{mail_from?: true}} = Session.handle_MAIL("sender@client.test", state)
    end

    test "without the :tls option neither STARTTLS nor AUTH is offered" do
      for opts <- [%{}, %{tls: :never}] do
        {keywords, _state} = ehlo_keywords(auth_state(%{opts: opts}))
        refute "STARTTLS" in keywords
        refute "AUTH" in keywords
      end
    end

    test "a protocol: :ssl listener is encrypted from the start" do
      previous = Application.get_env(:feather, :smtp_server)

      Application.put_env(:feather, :smtp_server,
        name: "Feather Test",
        protocol: :ssl,
        sessionoptions: [tls: :always]
      )

      on_exit(fn ->
        if previous do
          Application.put_env(:feather, :smtp_server, previous)
        else
          Application.delete_env(:feather, :smtp_server)
        end
      end)

      {:ok, _banner, state} = Session.init("mta.test", 1, {127, 0, 0, 1}, [])
      assert state.tls_active

      {keywords, state} = ehlo_keywords(%{state | pipeline: [{PasswordAuth, %{}}]})
      assert "AUTH" in keywords
      refute "STARTTLS" in keywords
      assert {:ok, _} = Session.handle_MAIL("sender@client.test", state)
    end

    test "a protocol: :tcp listener starts in clear text" do
      {:ok, _banner, state} = init_session(tls: :always)
      refute state.tls_active
    end
  end

  defmodule CaptureData do
    def data(raw, meta, %{pid: pid} = state) do
      send(pid, {:data, raw, meta})
      {:ok, meta, state}
    end
  end

  defp capture_state(overrides \\ %{}) do
    new_state(Map.merge(%{pipeline: [{CaptureData, %{pid: self()}}]}, overrides))
  end

  defp send_data(state, to \\ ["rcpt@mta.test"], data \\ "Subject: hi\r\n\r\nbody") do
    {:ok, state} = Session.handle_MAIL("sender@client.test", state)
    Session.handle_DATA("sender@client.test", to, data, state)
  end

  describe "Received: trace header (RFC 5321 §4.4)" do
    test "each accepted message gets a Received: field on top" do
      {:ok, _exts, state} = Session.handle_EHLO("client.test", [], capture_state())
      assert {:ok, _reply, _state} = send_data(state)

      assert_received {:data, raw, meta}
      assert raw =~ ~r/\AReceived: from client\.test \(\[127\.0\.0\.1\]\)\r\n/
      assert raw =~ "by mta.test (Feather) with ESMTP id "
      assert raw =~ "for <rcpt@mta.test>;"
      assert String.ends_with?(raw, "Subject: hi\r\n\r\nbody")
      assert meta.helo == "client.test"
      assert String.starts_with?(raw, meta.received_header)
    end

    test "the protocol keyword reflects HELO, TLS and AUTH (RFC 3848)" do
      {:ok, state} = Session.handle_HELO("client.test", capture_state())
      send_data(state)
      assert_received {:data, raw, _meta}
      assert raw =~ " with SMTP id "

      {:ok, _exts, state} =
        Session.handle_EHLO("client.test", [], capture_state(%{tls_active: true}))

      {:ok, state} = Session.handle_AUTH(:plain, "user", "pass", state)
      send_data(state)
      assert_received {:data, raw, _meta}
      assert raw =~ " with ESMTPSA id "
    end

    test "the for clause is omitted with several recipients" do
      {:ok, _exts, state} = Session.handle_EHLO("client.test", [], capture_state())
      send_data(state, ["a@mta.test", "b@mta.test"])

      assert_received {:data, raw, _meta}
      refute raw =~ "for <"
    end

    test "header syntax in the HELO argument is not copied into the field" do
      {:ok, state} = Session.handle_HELO("evil)\r\nX-Injected: 1", capture_state())
      send_data(state)

      assert_received {:data, raw, _meta}
      refute raw =~ ~r/^X-Injected:/m
    end

    test "a message with too many Received: fields is rejected as a loop (RFC 5321 §6.3)" do
      {:ok, _exts, state} = Session.handle_EHLO("client.test", [], capture_state())
      trace = String.duplicate("Received: from x by y; date\r\n", 100)

      assert {:error, reply, state} =
               send_data(state, ["rcpt@mta.test"], trace <> "Subject: hi\r\n\r\nbody")

      assert reply =~ "554 5.4.6"
      refute state.mail_from?
      refute_received {:data, _raw, _meta}

      trace = String.duplicate("Received: from x by y; date\r\n", 99)

      assert {:ok, _reply, _state} =
               send_data(state, ["rcpt@mta.test"], trace <> "Subject: hi\r\n\r\nbody")
    end
  end

  describe "internationalized addresses (RFC 6531, IDNA 2008)" do
    test "envelope domains reach adapters in lowercase ASCII, local parts unchanged" do
      {:ok, _exts, state} = Session.handle_EHLO("client.test", [], capture_state())
      {:ok, state} = Session.handle_MAIL("Иван@Пример.РФ", state)
      assert {:ok, state} = Session.handle_RCPT("Rcpt@MTA.Test", state)

      Session.handle_DATA("Иван@Пример.РФ", ["Rcpt@MTA.Test"], "Subject: hi\r\n\r\nbody", state)

      assert_received {:data, raw, meta}
      assert meta.from == "Иван@xn--e1afmkfd.xn--p1ai"
      assert meta.to == ["Rcpt@mta.test"]
      assert raw =~ " with UTF8SMTP id "
    end

    test "ASCII-only envelopes keep the ESMTP keyword" do
      {:ok, _exts, state} = Session.handle_EHLO("client.test", [], capture_state())
      send_data(state, ["rcpt@пример.рф"])

      assert_received {:data, raw, meta}
      assert meta.to == ["rcpt@xn--e1afmkfd.xn--p1ai"]
      assert raw =~ " with ESMTP id "
    end

    test "an address with several @ is refused: it may be relayed by the next server" do
      address = "victim@evil.test@client.test"
      assert {:error, "553 5.1.7" <> _, _} = Session.handle_MAIL(address, new_state())

      {:ok, state} = Session.handle_MAIL("sender@client.test", new_state())
      assert {:error, "553 5.1.3" <> _, _} = Session.handle_RCPT(address, state)
    end

    test "domains IDNA 2008 refuses are rejected at MAIL and RCPT" do
      assert {:error, "553 5.1.7" <> _, _} = Session.handle_MAIL("a@😀.com", new_state())

      {:ok, state} = Session.handle_MAIL("sender@client.test", new_state())
      assert {:error, "553 5.1.3" <> _, _} = Session.handle_RCPT("b@a.-рф", state)
      # A Unicode line separator, or a C1 control, in the local part.
      assert {:error, "553 5.1.3" <> _, _} = Session.handle_RCPT("a\u2028b@x.test", state)
      assert {:error, "553 5.1.3" <> _, _} = Session.handle_RCPT("a\u0085b@x.test", state)
    end

    test "ASCII labels are only lowercased, in a Unicode domain as in an ASCII one" do
      {:ok, state} = Session.handle_MAIL("sender@client.test", new_state())

      for rcpt <- ["b@a_b.рф", "b@a_b.com"] do
        assert {:ok, _} = Session.handle_RCPT(rcpt, state), rcpt
      end
    end
  end

  describe "unknown commands (RFC 5321 §4.2)" do
    test "an unrecognized command is answered with 500" do
      assert {reply, state} = Session.handle_other("FOOBAR", "", new_state())

      assert to_string(reply) =~ "500"
      assert state.unknown_commands == 1
    end

    test "a recognized but unimplemented command is answered with 502" do
      for cmd <- ~w(EXPN HELP ETRN BDAT) do
        assert {reply, _state} = Session.handle_other(cmd, "", new_state())
        assert to_string(reply) =~ "502"
      end
    end

    test "the verb is matched case-insensitively" do
      assert {reply, _state} = Session.handle_other("help", "", new_state())
      assert to_string(reply) =~ "502"
    end

    test "repeated unknown commands close the session with 421" do
      state =
        Enum.reduce(1..9, new_state(%{opts: %{max_unknown_commands: 10}}), fn _i, acc ->
          assert {reply, next} = Session.handle_other("FOOBAR", "", acc)
          assert to_string(reply) =~ "500"
          next
        end)

      assert {reply, state} = Session.handle_other("FOOBAR", "", state)
      assert to_string(reply) =~ "421"
      assert state.unknown_commands == 10

      # The shutdown is deferred so gen_smtp can write the 421 first.
      assert_received :close_session
      assert {:stop, :normal, ^state} = Session.handle_info(:close_session, state)
    end

    test "the limit is configurable via session options" do
      state = new_state(%{opts: %{max_unknown_commands: 2}})

      assert {reply, state} = Session.handle_other("FOOBAR", "", state)
      assert to_string(reply) =~ "500"

      assert {reply, _state} = Session.handle_other("FOOBAR", "", state)
      assert to_string(reply) =~ "421"
    end

    test "unrelated info messages keep the inactivity timeout armed" do
      state = new_state()
      assert {:noreply, ^state, timeout} = Session.handle_info(:something_else, state)
      assert timeout == 180_000
    end
  end

  describe "session duration cap" do
    test "init arms the deadline from the session options" do
      assert {:ok, _banner, _state} = init_session(max_session_duration: 1)

      assert_receive :session_deadline, 2_000
    end

    test ":infinity disables the deadline" do
      assert {:ok, _banner, _state} = init_session(max_session_duration: :infinity)

      refute_receive :session_deadline, 200
    end

    test "the deadline runs the timeout path of gen_smtp" do
      state = new_state()

      # A zero timeout makes gen_smtp send its own 421 reply and close the
      # connection.
      assert {:noreply, ^state, 0} = Session.handle_info(:session_deadline, state)
    end

    test "the deadline also arms an unconditional shutdown" do
      state = new_state()

      Session.handle_info(:session_deadline, state)

      assert_receive :close_session, 3_000
      assert {:stop, :normal, ^state} = Session.handle_info(:close_session, state)
    end
  end
end
