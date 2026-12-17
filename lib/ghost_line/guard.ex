defmodule GhostLine.Guard do
  @moduledoc """
  Crawl scope guard struct and pure global URL filter helpers.
  """

  @type t :: %__MODULE__{
          allow?: boolean(),
          allow_all?: boolean(),
          deny_all?: boolean(),
          allow_paths: [String.t()],
          deny_paths: [String.t()],
          deny_queries: [String.t()]
        }

  defstruct allow?: false,
            allow_all?: false,
            deny_all?: false,
            allow_paths: [],
            deny_paths: [],
            deny_queries: []

  @doc """
  Returns `true` when the URI path does not end with a denied extension.
  """
  @spec allow_extension?(String.t() | nil, [String.t()]) :: boolean()
  def allow_extension?(_path, []), do: true
  def allow_extension?(nil, _extensions), do: true

  def allow_extension?(path, extensions) when is_binary(path) do
    not (path |> Path.basename() |> String.downcase() |> String.ends_with?(extensions))
  end

  @doc """
  Returns `true` when neither the raw string nor its percent-decoded form contains a denied fragment.
  """
  @spec allow_fragments?(String.t() | nil, [String.t()]) :: boolean()
  def allow_fragments?(_value, []), do: true
  def allow_fragments?(nil, _fragments), do: true

  def allow_fragments?(value, fragments) when is_binary(value) do
    if String.contains?(String.downcase(value), fragments) do
      false
    else
      decoded = safe_uri_decode(value)
      not String.contains?(String.downcase(decoded), fragments)
    end
  end

  @doc """
  Returns `true` when the non-empty path segment count is within `max_segments`.
  """
  @spec allow_segments?(String.t() | nil, pos_integer() | nil) :: boolean()
  def allow_segments?(_path, nil), do: true
  def allow_segments?(nil, _max), do: true

  def allow_segments?(path, max) when is_binary(path) and is_integer(max) do
    count_segments(path, 0, max) <= max
  end

  @doc """
  Returns `true` when `value` matches at least one compiled regex in `regexes`.
  """
  @spec any_match?(String.t() | nil, [Regex.t()]) :: boolean()
  def any_match?(_value, []), do: false
  def any_match?(nil, _regexes), do: false

  def any_match?(value, regexes) when is_binary(value) do
    Enum.any?(regexes, &Regex.match?(&1, value))
  end

  defp count_segments(_path, count, max) when count > max, do: count

  defp count_segments(path, count, max) do
    case :binary.split(path, "/") do
      [""] -> count
      [_segment] -> count + 1
      ["", rest] -> count_segments(rest, count, max)
      [_segment, rest] -> count_segments(rest, count + 1, max)
    end
  end

  defp safe_uri_decode(value) do
    URI.decode(value)
  rescue
    ArgumentError -> value
  end
end
