defmodule FeatherAdapters.Access.NullMXSenderTest do
  use ExUnit.Case, async: true

  alias FeatherAdapters.Access.NullMXSender

  @answers %{
    "nomail.test" => {:ok, [{0, ""}], 300},
    "stray.test" => {:ok, [{0, ""}, {10, "mx.stray.test"}], 300},
    "ok.test" => {:ok, [{10, "mx.ok.test"}], 300},
    "down.test" => {:error, :timeout},
    "gone.test" => {:nxdomain, 300}
  }

  defp state(opts \\ []) do
    resolver = fn name, :mx, _timeout -> Map.fetch!(@answers, name) end
    NullMXSender.init_session([resolver: resolver, cache: false] ++ opts)
  end

  test "a sender whose domain has a null MX is refused with 5.7.27 (RFC 7505)" do
    assert {:halt, reason, _} = NullMXSender.mail("a@nomail.test", %{}, state())

    assert NullMXSender.format_reason(reason) ==
             "550 5.7.27 Sender address nomail.test has null MX"
  end

  test "other senders, and the null reverse-path, are accepted" do
    for from <- [
          "a@ok.test",
          "a@stray.test",
          "a@down.test",
          "a@gone.test",
          "a@x.a..b",
          "a@a\\.b.test",
          "",
          "postmaster"
        ] do
      assert {:ok, _, _} = NullMXSender.mail(from, %{}, state()), from
    end
  end

  test "authenticated senders skip the check unless told otherwise" do
    assert {:ok, _, _} = NullMXSender.mail("a@nomail.test", %{user: "a"}, state())

    assert {:halt, _, _} =
             NullMXSender.mail("a@nomail.test", %{user: "a"}, state(skip_authenticated: false))
  end
end
