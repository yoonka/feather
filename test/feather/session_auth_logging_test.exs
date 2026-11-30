defmodule Feather.SessionAuthLoggingTest do
  # The SMTP session answers every rejected AUTH with a fixed "535
  # Authentication failed.", so Feather.Session must log the reason the
  # rejecting adapter gave. Each test drives handle_AUTH/4 with a real auth
  # adapter and checks the log line: adapter, user, peer, underlying reason,
  # and never the password.
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias Feather.Session
  alias FeatherAdapters.Auth.{EncryptedProvisionedPassword, PamAuth, SimpleAuth, ZitadelIdP}

  @password "s3cret-must-not-be-logged"

  defp state(pipeline) do
    %{
      hostname: "mta.test",
      pipeline: pipeline,
      meta: %{ip: {203, 0, 113, 7}},
      opts: %{},
      mail_from?: false,
      authenticated?: false
    }
  end

  defp auth(pipeline, user, password \\ @password) do
    log =
      capture_log([level: :warning], fn ->
        send(self(), {:result, Session.handle_AUTH(:plain, user, password, state(pipeline))})
      end)

    assert_received {:result, result}
    {result, log}
  end

  defp assert_logged(log, adapter, user, reason, ip \\ "203.0.113.7") do
    assert log =~ "[AUTH] Authentication failed"
    assert log =~ "adapter=#{inspect(adapter)}"
    assert log =~ "user=#{inspect(user)}"
    assert log =~ "ip=#{ip}"
    assert log =~ reason
    refute log =~ @password
  end

  describe "SimpleAuth" do
    setup do
      [pipeline: [{SimpleAuth, SimpleAuth.init_session(users: %{"alice" => "right"})}]]
    end

    test "logs an unknown user", %{pipeline: pipeline} do
      {{:error, reply, _}, log} = auth(pipeline, "mallory")
      assert reply == "535 Authentication failed"
      assert_logged(log, SimpleAuth, "mallory", "{:invalid_credentials, :user_not_found}")
    end

    test "logs a wrong password", %{pipeline: pipeline} do
      {{:error, _, _}, log} = auth(pipeline, "alice")
      assert_logged(log, SimpleAuth, "alice", "{:invalid_credentials, :password_mismatch}")
    end

    test "a successful AUTH logs nothing", %{pipeline: pipeline} do
      {{:ok, _}, log} = auth(pipeline, "alice", "right")
      refute log =~ "[AUTH]"
    end
  end

  describe "EncryptedProvisionedPassword" do
    setup do
      dir = Path.join(System.tmp_dir!(), "feather_auth_log_#{System.unique_integer([:positive])}")
      File.mkdir_p!(dir)
      on_exit(fn -> File.rm_rf!(dir) end)
      path = Path.join(dir, "keystore.json")

      {:ok, %{encrypted_blob: blob}} =
        EncryptedProvisionedPassword.provision_user("alice",
          keystore_path: path,
          secret_key: "k1",
          password: "right"
        )

      {:ok, %{encrypted_blob: other_key_blob}} =
        EncryptedProvisionedPassword.provision_user("tmp",
          keystore_path: Path.join(dir, "other.json"),
          secret_key: "k2",
          password: "right"
        )

      adapter = EncryptedProvisionedPassword.init_session(keystore_path: path, secret_key: "k1")

      [
        pipeline: [{EncryptedProvisionedPassword, adapter}],
        blob: blob,
        other_key_blob: other_key_blob
      ]
    end

    test "logs an unknown user", %{pipeline: pipeline, blob: blob} do
      {{:error, _, _}, log} = auth(pipeline, "bob", blob)
      assert_logged(log, EncryptedProvisionedPassword, "bob", ":user_not_found")
    end

    test "logs a blob that does not decrypt", %{pipeline: pipeline, other_key_blob: blob} do
      {{:error, _, _}, log} = auth(pipeline, "alice", blob)
      assert_logged(log, EncryptedProvisionedPassword, "alice", ":decryption_failed")
    end

    test "logs a blob that is not a blob at all", %{pipeline: pipeline} do
      {{:error, _, _}, log} = auth(pipeline, "alice")
      assert_logged(log, EncryptedProvisionedPassword, "alice", ":decryption_failed")
    end

    test "accepts the provisioned blob", %{pipeline: pipeline, blob: blob} do
      assert {{:ok, _}, ""} = auth(pipeline, "alice", blob)
    end
  end

  describe "PamAuth" do
    @tag :tmp_dir
    test "logs the PAM helper's output and exit code", %{tmp_dir: dir} do
      bin = Path.join(dir, "pam_auth")
      File.write!(bin, "#!/bin/sh\necho 'pam_authenticate: Authentication failure'\nexit 7\n")
      File.chmod!(bin, 0o755)

      pipeline = [{PamAuth, PamAuth.init_session(binary_path: bin)}]
      {{:error, _, _}, log} = auth(pipeline, "alice")

      assert_logged(
        log,
        PamAuth,
        "alice",
        ~s({:auth_failed, "pam_authenticate: Authentication failure", 7})
      )
    end
  end

  describe "AuthRateLimit (a non-credential adapter halting AUTH)" do
    setup do
      start_supervised!(Feather.Storage)
      :ok
    end

    test "logs the block" do
      limiter = FeatherAdapters.RateLimit.AuthRateLimit
      users = %{"alice" => "right"}

      pipeline = [
        {limiter, limiter.init_session(max_attempts: 1, exempt_ips: [])},
        {SimpleAuth, SimpleAuth.init_session(users: users)}
      ]

      auth(pipeline, "alice")
      auth(pipeline, "alice")
      {{:error, _, _}, log} = auth(pipeline, "alice")
      assert_logged(log, limiter, "alice", "{:auth_blocked,")
    end
  end

  describe "ZitadelIdP" do
    @user_id "u-1"

    # Zitadel's answer to the second-factor check that follows a password check.
    @default_routes %{
      "GET /v2/users/u-1/authentication_methods" =>
        {200, %{"authMethodTypes" => ["AUTHENTICATION_METHOD_TYPE_PASSWORD"]}}
    }

    # A stub Zitadel: `routes` maps "METHOD /path" to {status, json_body}.
    defp zitadel(routes, opts \\ []) do
      adapter = fn %Req.Request{} = req ->
        key = "#{req.method |> to_string() |> String.upcase()} #{req.url.path}"
        {status, body} = Map.fetch!(Map.merge(@default_routes, routes), key)
        {req, Req.Response.new(status: status, body: body)}
      end

      state =
        ZitadelIdP.init_session(
          [
            issuer: "https://zitadel.test",
            service_pat: "service-pat",
            project_id: "p-1",
            req_options: [adapter: adapter]
          ] ++ opts
        )

      [{ZitadelIdP, state}]
    end

    defp human(verified?) do
      %{
        "result" => [
          %{
            "userId" => @user_id,
            "username" => "alice",
            "human" => %{"email" => %{"email" => "alice@x.test", "isVerified" => verified?}}
          }
        ]
      }
    end

    @session_ok {201, %{"sessionToken" => "tok"}}
    @grant_ok {200, %{"result" => [%{"roleKeys" => ["mail.access"]}]}}

    test "unverified email: logs :email_not_verified while the client gets a plain 535" do
      pipeline =
        zitadel(%{
          "POST /v2/users" => {200, human(false)},
          "POST /v2/sessions" => @session_ok,
          "POST /management/v1/users/grants/_search" => @grant_ok
        })

      {{:error, reply, _}, log} = auth(pipeline, "alice@x.test")
      assert reply == "535 5.7.8 Authentication failed"
      assert_logged(log, ZitadelIdP, "alice@x.test", "reason=:email_not_verified")
    end

    test "a session refused by Zitadel logs Zitadel's own error, not just :invalid_credentials" do
      error = %{
        "code" => 9,
        "message" => "Errors.User.NotVerified (EXAMPLE-1)",
        "details" => [%{"@type" => "type.googleapis.com/zitadel.v1.ErrorDetail"}]
      }

      pipeline =
        zitadel(%{
          "POST /v2/users" => {200, human(false)},
          "POST /v2/sessions" => {400, error}
        })

      {{:error, reply, _}, log} = auth(pipeline, "alice@x.test")
      assert reply == "535 5.7.8 Authentication failed"
      assert_logged(log, ZitadelIdP, "alice@x.test", "{:invalid_credentials, {400,")
      assert log =~ "Errors.User.NotVerified (EXAMPLE-1)"
    end

    test "logs a wrong password with Zitadel's error" do
      pipeline =
        zitadel(%{
          "POST /v2/users" => {200, human(true)},
          "POST /v2/sessions" =>
            {400, %{"code" => 3, "message" => "Errors.User.Password.Invalid (COMMAND-3M0fs)"}}
        })

      {_, log} = auth(pipeline, "alice@x.test")
      assert_logged(log, ZitadelIdP, "alice@x.test", "Errors.User.Password.Invalid")
    end

    test "logs an unknown user" do
      pipeline = zitadel(%{"POST /v2/users" => {200, %{"result" => []}}})
      {_, log} = auth(pipeline, "nobody@x.test")
      assert_logged(log, ZitadelIdP, "nobody@x.test", "{:invalid_credentials, :user_not_found}")
    end

    test "logs MFA, a missing role and a PAT for another account" do
      mfa =
        zitadel(%{
          "POST /v2/users" => {200, human(true)},
          "POST /v2/sessions" => {201, %{"sessionToken" => "t", "challenges" => %{"otp" => %{}}}}
        })

      assert_logged(elem(auth(mfa, "alice"), 1), ZitadelIdP, "alice", "reason=:mfa_required")

      no_role =
        zitadel(%{
          "POST /v2/users" => {200, human(true)},
          "POST /v2/sessions" => @session_ok,
          "POST /management/v1/users/grants/_search" => {200, %{"result" => []}}
        })

      assert_logged(elem(auth(no_role, "alice"), 1), ZitadelIdP, "alice", "reason=:scope_missing")

      machine =
        zitadel(%{
          "POST /v2/users" => {200, %{"result" => [%{"userId" => @user_id, "machine" => %{}}]}},
          "GET /oidc/v1/userinfo" => {200, %{"sub" => "someone-else"}}
        })

      assert_logged(elem(auth(machine, "svc"), 1), ZitadelIdP, "svc", "reason=:user_mismatch")
    end

    test "logs a Zitadel outage with the HTTP status and body" do
      pipeline = zitadel(%{"POST /v2/users" => {503, %{"message" => "upstream down"}}})
      {_, log} = auth(pipeline, "alice")
      assert_logged(log, ZitadelIdP, "alice", "{:zitadel_failed, {503,")
      assert log =~ "upstream down"
    end
  end

  describe "over the SMTP wire" do
    # The full path: a real listener, the real session module, ZitadelIdP
    # with a stub Zitadel whose user has an unverified email.
    setup do
      start_supervised!({Task.Supervisor, name: Feather.DeliverySupervisor})
      start_supervised!(Feather.PipelineManager)

      stub = fn %Req.Request{} = req ->
        {status, body} =
          case req.url.path do
            "/v2/users" ->
              {200,
               %{
                 "result" => [
                   %{
                     "userId" => "u-1",
                     "human" => %{"email" => %{"email" => "alice@x.test", "isVerified" => false}}
                   }
                 ]
               }}

            "/v2/sessions" ->
              {201, %{"sessionToken" => "tok"}}

            "/v2/users/u-1/authentication_methods" ->
              {200, %{"authMethodTypes" => ["AUTHENTICATION_METHOD_TYPE_PASSWORD"]}}
          end

        {req, Req.Response.new(status: status, body: body)}
      end

      Feather.PipelineManager.update_pipeline([
        {ZitadelIdP,
         issuer: "https://zitadel.test",
         service_pat: "service-pat",
         project_id: "p-1",
         req_options: [adapter: stub]}
      ])

      previous = Application.get_env(:feather, :smtp_server)
      {:ok, l} = :gen_tcp.listen(0, [])
      {:ok, port} = :inet.port(l)
      :gen_tcp.close(l)
      name = :"smtp_auth_log_test_#{System.unique_integer([:positive])}"

      # Feather.Session offers AUTH only on an encrypted connection, so the
      # listener is implicit TLS, with a throwaway certificate.
      %{server_config: server_config} =
        :public_key.pkix_test_data(%{
          server_chain: %{
            root: [key: {:rsa, 2048, 65_537}],
            peer: [key: {:rsa, 2048, 65_537}]
          },
          client_chain: %{
            root: [key: {:rsa, 2048, 65_537}],
            peer: [key: {:rsa, 2048, 65_537}]
          }
        })

      options = [
        name: "Feather Auth Log Test",
        port: port,
        address: {127, 0, 0, 1},
        domain: "mta.test",
        protocol: :ssl,
        sessionoptions: [
          tls: :always,
          tls_options: Keyword.take(server_config, [:cert, :key]),
          callbackoptions: []
        ]
      ]

      Application.put_env(:feather, :smtp_server, options)

      {:ok, _} =
        :gen_smtp_server.start(
          name,
          Feather.Session,
          Feather.FeatherMailServer.listener_options(options)
        )

      on_exit(fn ->
        :gen_smtp_server.stop(name)

        if previous,
          do: Application.put_env(:feather, :smtp_server, previous),
          else: Application.delete_env(:feather, :smtp_server)
      end)

      %{port: port}
    end

    test "client gets a generic 535, the log keeps :email_not_verified", %{port: port} do
      log =
        capture_log([level: :warning], fn ->
          {:ok, sock} =
            :ssl.connect(~c"127.0.0.1", port, [
              :binary,
              active: false,
              packet: :line,
              verify: :verify_none
            ])

          {:ok, "220" <> _} = :ssl.recv(sock, 0, 2_000)
          :ok = :ssl.send(sock, "EHLO client.test\r\n")
          assert read_until_final(sock) =~ "250 "

          auth = Base.encode64("\0alice@x.test\0#{@password}")
          :ok = :ssl.send(sock, "AUTH PLAIN #{auth}\r\n")
          send(self(), {:reply, read_until_final(sock)})
          :ssl.close(sock)
        end)

      assert_received {:reply, reply}
      assert reply == "535 Authentication failed.\r\n"
      assert_logged(log, ZitadelIdP, "alice@x.test", "reason=:email_not_verified", "127.0.0.1")
    end
  end

  defp read_until_final(sock) do
    case :ssl.recv(sock, 0, 2_000) do
      {:ok, <<_::binary-size(3), "-", _::binary>>} -> read_until_final(sock)
      {:ok, line} -> line
    end
  end
end
