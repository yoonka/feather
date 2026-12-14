defmodule Feather.DMARC.Punycode do
  @moduledoc false
  # The Punycode decoder of RFC 3492 §6.2, for the A-labels of a domain.
  # Only the decoding direction is needed: `Feather.DMARC` looks up public
  # suffixes, which the list holds in Unicode.

  @base 36
  @tmin 1
  @tmax 26
  @skew 38
  @damp 700
  @initial_bias 72
  @initial_n 128
  # A label is at most 63 octets, so no decoded label is longer.
  @max_length 63

  @doc "The Unicode form of the part of an A-label after `xn--`."
  @spec decode(binary()) :: {:ok, String.t()} | :error
  def decode(encoded) when byte_size(encoded) <= @max_length do
    {basic, extended} =
      case :binary.matches(encoded, "-") do
        [] -> {"", encoded}
        matches -> split_at(encoded, matches |> List.last() |> elem(0))
      end

    with true <- ascii?(basic),
         {:ok, codepoints} <-
           insert(extended, String.to_charlist(String.downcase(basic)), @initial_n, 0, @initial_bias) do
      {:ok, List.to_string(codepoints)}
    else
      _ -> :error
    end
  rescue
    _ -> :error
  end

  def decode(_encoded), do: :error

  defp split_at(encoded, pos),
    do: {binary_part(encoded, 0, pos), binary_part(encoded, pos + 1, byte_size(encoded) - pos - 1)}

  defp ascii?(text), do: for(<<c <- text>>, reduce: true, do: (acc -> acc and c < 128))

  defp insert("", output, _n, _i, _bias), do: {:ok, output}

  defp insert(input, output, n, i, bias) do
    with {:ok, rest, new_i} <- read_delta(input, i, 1, @base, bias) do
      length = length(output) + 1
      bias = adapt(new_i - i, length, i == 0)
      n = n + div(new_i, length)
      position = rem(new_i, length)

      if n > 0x10FFFF or n in 0xD800..0xDFFF or length > @max_length do
        :error
      else
        insert(rest, List.insert_at(output, position, n), n, position + 1, bias)
      end
    end
  end

  defp read_delta("", _i, _w, _k, _bias), do: :error

  defp read_delta(<<char, rest::binary>>, i, w, k, bias) do
    with {:ok, digit} <- digit(char) do
      i = i + digit * w

      t =
        cond do
          k <= bias -> @tmin
          k >= bias + @tmax -> @tmax
          true -> k - bias
        end

      if digit < t,
        do: {:ok, rest, i},
        else: read_delta(rest, i, w * (@base - t), k + @base, bias)
    end
  end

  defp digit(c) when c in ?a..?z, do: {:ok, c - ?a}
  defp digit(c) when c in ?A..?Z, do: {:ok, c - ?A}
  defp digit(c) when c in ?0..?9, do: {:ok, c - ?0 + 26}
  defp digit(_c), do: :error

  defp adapt(delta, points, first?) do
    delta = if first?, do: div(delta, @damp), else: div(delta, 2)
    delta = delta + div(delta, points)
    adapt_loop(delta, 0)
  end

  defp adapt_loop(delta, k) when delta > div((@base - @tmin) * @tmax, 2),
    do: adapt_loop(div(delta, @base - @tmin), k + @base)

  defp adapt_loop(delta, k), do: k + div((@base - @tmin + 1) * delta, delta + @skew)
end
