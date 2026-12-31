defmodule Feather.DKIM.MessageTest do
  use ExUnit.Case, async: true

  alias Feather.DKIM.Message

  # Every LF without a CR before it gets one; nothing else changes. (The
  # first version split at every LF and dropped one CR from each piece, the
  # last one too, so it also lost a CR that ended the message.)
  defp reference(raw) do
    raw
    |> :binary.split("\n", [:global])
    |> then(fn pieces ->
      {init, [last]} = Enum.split(pieces, -1)
      Enum.map(init, &String.replace_suffix(&1, "\r", "")) ++ [last]
    end)
    |> Enum.join("\r\n")
  end

  defp measure(fun) do
    Task.async(fn ->
      result = fun.()
      {result, :erlang.process_info(self(), :memory) |> elem(1)}
    end)
    |> Task.await(30_000)
  end

  describe "to_crlf/1" do
    test "gives what splitting at every LF gives" do
      cases = ["", "a", "\n", "\r\n", "\r", "\r\r\n", "\n\n", "a\nb\r\nc\n", "\r\n\n\r", "x\r"]

      for raw <- cases, do: assert(Message.to_crlf(raw) == reference(raw), inspect(raw))

      for _ <- 1..2_000 do
        raw =
          for _ <- 1..:rand.uniform(40), into: "", do: Enum.random(["a", "\r", "\n", "\r\n", " "])

        assert Message.to_crlf(raw) == reference(raw), inspect(raw)
      end
    end

    test "a message already in CRLF comes back as the same binary" do
      raw = "Subject: x\r\n\r\nbody\r\n"
      assert :erts_debug.same(Message.to_crlf(raw), raw)
    end

    test "memory goes by the size of the message, not by its number of lines" do
      # 5 MB of empty lines in CRLF, and 5 MB of bare LF.
      for {raw, lines} <- [
            {String.duplicate("\r\n", 2_500_000), 2_500_000},
            {String.duplicate("\n", 5_000_000), 5_000_000}
          ] do
        {converted, memory} = measure(fn -> Message.to_crlf(raw) end)
        assert byte_size(converted) == 2 * lines
        # Splitting into lines took gigabytes.
        assert memory < 100_000_000
      end
    end
  end

  test "parse/1 of a body of empty lines stays small" do
    raw = "From: a@b.test\r\n\r\n" <> String.duplicate("\r\n", 2_500_000)
    {message, memory} = measure(fn -> Message.parse(raw) end)
    assert [_] = message.headers
    assert memory < 100_000_000
  end
end
