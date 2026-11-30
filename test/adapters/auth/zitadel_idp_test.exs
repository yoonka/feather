defmodule FeatherAdapters.Auth.ZitadelIdPTest do
  use ExUnit.Case, async: true

  alias FeatherAdapters.Auth.ZitadelIdP

  # A Req adapter standing in for Zitadel. Req runs it in the calling
  # process, so each test keeps its routes in the process dictionary and
  # receives every request as a message.
  defmodule Zitadel do
    def run(request) do
      body =
        case request.body do
          nil -> nil
          iodata -> iodata |> IO.iodata_to_binary() |> Jason.decode!()
        end

      call = {request.method, request.url.path, body}
      send(self(), {:zitadel, call})
      {status, reply} = Process.get(:zitadel_routes).(call)

      response =
        Req.Response.new(
          status: status,
          headers: %{"content-type" => ["application/json"]},
          body: Jason.encode!(reply)
        )

      {request, response}
    end
  end

  @user_id "300000000000000001"

  @human %{
    "userId" => @user_id,
    "username" => "anna",
    "human" => %{"email" => %{"email" => "anna@example.com", "isVerified" => true}}
  }

  defp routes(overrides \\ %{}) do
    defaults = %{
      users: {200, %{"result" => [@human]}},
      session: {201, %{"sessionId" => "sess-1", "sessionToken" => "tok-1"}},
      delete: {200, %{}},
      methods: {200, %{"authMethodTypes" => ["AUTHENTICATION_METHOD_TYPE_PASSWORD"]}},
      grants: {200, %{"result" => [%{"roleKeys" => ["mail.access"]}]}}
    }

    r = Map.merge(defaults, overrides)

    Process.put(:zitadel_routes, fn
      {:post, "/v2/users", _} -> r.users
      {:post, "/v2/sessions", _} -> r.session
      {:delete, "/v2/sessions/" <> _, _} -> r.delete
      {:get, "/v2/users/" <> _, _} -> r.methods
      {:post, "/management/v1/users/grants/_search", _} -> r.grants
    end)
  end

  defp state(opts \\ []) do
    ZitadelIdP.init_session(
      [
        issuer: "https://auth.test/",
        service_pat: "service-pat",
        project_id: "p1",
        req_options: [adapter: Zitadel]
      ] ++ opts
    )
  end

  defp login(state, password \\ "secret") do
    ZitadelIdP.auth({"anna@example.com", password}, %{}, state)
  end

  describe "a person's password" do
    test "is checked with a short-lived session, which is deleted afterwards" do
      routes()
      assert {:ok, %{user: "anna", authenticated: true}, _} = login(state())

      assert_received {:zitadel, {:post, "/v2/sessions", body}}
      assert body["checks"]["password"]["password"] == "secret"
      assert body["lifetime"] == "60s"

      assert_received {:zitadel, {:delete, "/v2/sessions/sess-1", %{"sessionToken" => "tok-1"}}}
    end

    test "the session lifetime is configurable" do
      routes()
      login(state(session_lifetime: 5))
      assert_received {:zitadel, {:post, "/v2/sessions", %{"lifetime" => "5s"}}}
    end

    test "a failed delete is logged and the login still succeeds" do
      routes(%{delete: {500, %{}}})

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          assert {:ok, _, _} = login(state())
        end)

      assert log =~ "could not delete session sess-1"
    end

    test "a wrong password creates no session to delete" do
      routes(%{session: {400, %{"message" => "Errors.User.Password.Invalid"}}})
      assert {:halt, {:invalid_credentials, {400, _}}, _} = login(state(), "wrong")
      refute_received {:zitadel, {:delete, _, _}}
    end
  end

  describe "MFA" do
    for factor <- ~w(TOTP U2F OTP_SMS OTP_EMAIL RECOVERY_CODE) do
      test "a person with #{factor} is rejected, and the session still deleted" do
        routes(%{
          methods:
            {200,
             %{
               "authMethodTypes" => [
                 "AUTHENTICATION_METHOD_TYPE_PASSWORD",
                 "AUTHENTICATION_METHOD_TYPE_#{unquote(factor)}"
               ]
             }}
        })

        assert {:halt, :mfa_required, _state} = login(state())
        assert ZitadelIdP.format_reason(:mfa_required) =~ ~r/\A535 /
        assert_received {:zitadel, {:delete, "/v2/sessions/sess-1", _}}
      end
    end

    test "a passkey or an identity provider is not a second factor" do
      routes(%{
        methods:
          {200,
           %{
             "authMethodTypes" => [
               "AUTHENTICATION_METHOD_TYPE_PASSWORD",
               "AUTHENTICATION_METHOD_TYPE_PASSKEY",
               "AUTHENTICATION_METHOD_TYPE_IDP"
             ]
           }}
      })

      assert {:ok, _, _} = login(state())
    end

    test ":allow_mfa_users skips the check" do
      routes(%{methods: {200, %{"authMethodTypes" => ["AUTHENTICATION_METHOD_TYPE_TOTP"]}}})
      assert {:ok, _, _} = login(state(allow_mfa_users: true))
      refute_received {:zitadel, {:get, "/v2/users/" <> _, _}}
    end

    test "when the methods cannot be read, the login fails temporarily" do
      routes(%{methods: {403, %{"message" => "permission denied"}}})
      assert {:halt, {:zitadel_failed, {403, _}} = reason, _} = login(state())
      assert ZitadelIdP.format_reason(reason) =~ ~r/\A454 /
    end
  end

  describe "a service account's token" do
    test "is checked without a session" do
      machine = %{"userId" => @user_id, "username" => "gitlab", "machine" => %{}}

      Process.put(:zitadel_routes, fn
        {:post, "/v2/users", _} -> {200, %{"result" => [machine]}}
        {:get, "/oidc/v1/userinfo", _} -> {200, %{"sub" => @user_id}}
        {:post, "/management/v1/users/grants/_search", _} ->
          {200, %{"result" => [%{"roleKeys" => ["mail.access"]}]}}
      end)

      assert {:ok, %{user: "gitlab"}, _} = login(state(), "the-pat")
      refute_received {:zitadel, {:post, "/v2/sessions", _}}
    end
  end
end
