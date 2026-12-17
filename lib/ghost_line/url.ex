defmodule GhostLine.URL do
  @moduledoc """
  Runtime URL normalization and host matching helpers used by compiled `GhostLine` modules.
  """

  @doc """
  Normalizes a host string to lowercase. Returns `nil` for non-binaries.
  """
  @spec normalize_host(String.t() | nil) :: String.t() | nil
  def normalize_host(host) when is_binary(host), do: downcase_fast(host)
  def normalize_host(_host), do: nil

  @doc false
  @spec downcase_fast(String.t()) :: String.t()
  def downcase_fast(value) when is_binary(value) do
    case scan_ascii(value) do
      :lower -> value
      :ascii -> downcase_ascii(value)
      :unicode -> String.downcase(value)
    end
  end

  defp scan_ascii(<<c, rest::binary>>) when c < 128 and not (c >= ?A and c <= ?Z),
    do: scan_ascii(rest)

  defp scan_ascii(<<>>), do: :lower
  defp scan_ascii(<<c, rest::binary>>) when c < 128, do: scan_ascii_only(rest)
  defp scan_ascii(_), do: :unicode

  defp scan_ascii_only(<<c, rest::binary>>) when c < 128, do: scan_ascii_only(rest)
  defp scan_ascii_only(<<>>), do: :ascii
  defp scan_ascii_only(_), do: :unicode

  defp downcase_ascii(value) do
    for <<c <- value>>, into: <<>> do
      if c >= ?A and c <= ?Z, do: <<c + 32>>, else: <<c>>
    end
  end

  @doc """
  Returns the alternate `www.` host form (`"www.a.com"` <-> `"a.com"`).
  """
  @spec www_variant(String.t()) :: String.t()
  def www_variant("www." <> rest), do: rest
  def www_variant(host), do: "www." <> host

  @doc """
  Returns parent domain suffixes for wildcard lookup, from most specific to least specific.

  For `"a.b.example.com"`, returns `["b.example.com", "example.com"]`.
  Single-label and two-label hosts return `[]`.
  """
  @spec wildcard_suffixes(String.t()) :: [String.t()]
  def wildcard_suffixes(host) when is_binary(host) do
    host
    |> String.split(".")
    |> collect_suffixes([])
  end

  defp collect_suffixes([_first | rest], acc) when length(rest) >= 2 do
    suffix = Enum.join(rest, ".")
    collect_suffixes(rest, [suffix | acc])
  end

  defp collect_suffixes(_parts, acc), do: Enum.reverse(acc)

  @doc """
  Filters `&`-delimited query parameters while preserving original value encoding.
  """
  @spec filter_query(String.t(), (String.t() -> boolean())) :: String.t() | nil
  def filter_query("", _reject?), do: nil

  def filter_query(query, reject?) when is_binary(query) and is_function(reject?, 1) do
    query
    |> :binary.split("&", [:global])
    |> filter_parts(reject?, [], false, query)
  end

  defp filter_parts([], _reject?, [], _changed?, _original), do: nil
  defp filter_parts([], _reject?, _acc, false, original), do: original

  defp filter_parts([], _reject?, acc, true, _original) do
    case acc |> Enum.reverse() |> Enum.join("&") do
      "" -> nil
      cleaned -> cleaned
    end
  end

  defp filter_parts([part | rest], reject?, acc, changed?, original) do
    if reject?.(part) do
      filter_parts(rest, reject?, acc, true, original)
    else
      filter_parts(rest, reject?, [part | acc], changed?, original)
    end
  end

  @doc """
  Applies a query cleaner function to `{url, uri}`, preserving original query encoding
  and any URL fragment.
  """
  @spec apply_query_cleaner(String.t(), URI.t(), (String.t() -> boolean())) ::
          {String.t(), URI.t()}
  def apply_query_cleaner(url, %URI{query: nil} = uri, _reject?), do: {url, uri}

  def apply_query_cleaner(url, %URI{query: query} = uri, reject?) do
    cleaned = filter_query(query, reject?)

    if cleaned == query do
      {url, uri}
    else
      rebuild_query_url(url, uri, cleaned)
    end
  end

  defp rebuild_query_url(url, %URI{} = uri, cleaned) do
    case :binary.match(url, "?") do
      {query_offset, 1} ->
        first_part = binary_part(url, 0, query_offset)
        replace_query_part(first_part, uri, cleaned)

      :nomatch ->
        updated = %URI{uri | query: cleaned}
        {URI.to_string(updated), updated}
    end
  end

  defp replace_query_part(first_part, %URI{fragment: fragment} = uri, nil) do
    frag_part = if is_binary(fragment), do: "#" <> fragment, else: ""
    {first_part <> frag_part, %URI{uri | query: nil}}
  end

  defp replace_query_part(first_part, %URI{fragment: fragment} = uri, new_query) do
    frag_part = if is_binary(fragment), do: "#" <> fragment, else: ""
    {first_part <> "?" <> new_query <> frag_part, %URI{uri | query: new_query}}
  end

  @doc """
  Truncates a URI's query string at the first occurrence of `marker`.
  """
  @spec truncate_query_at(URI.t(), String.t()) :: URI.t()
  def truncate_query_at(%URI{query: nil} = uri, _marker), do: uri

  def truncate_query_at(%URI{query: query} = uri, marker) when is_binary(query) do
    case :binary.match(query, marker) do
      :nomatch -> uri
      {0, _length} -> %URI{uri | query: nil}
      {offset, _length} -> %URI{uri | query: binary_part(query, 0, offset)}
    end
  end
end
