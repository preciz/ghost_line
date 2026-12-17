defmodule GhostLine.Guard do
  @moduledoc """
  Crawl scope guard struct and pure URL filter helpers.
  """

  alias GhostLine.URL

  @type policy :: :allow | :deny | :scoped

  @type t :: %__MODULE__{
          policy: policy(),
          allow?: boolean(),
          allow_paths: [String.t()],
          deny_paths: [String.t()],
          deny_queries: [String.t()]
        }

  defstruct policy: :deny,
            allow?: false,
            allow_paths: [],
            deny_paths: [],
            deny_queries: []

  @doc """
  Returns `true` when the URI path does not end with a denied extension.
  """
  @spec allow_extension?(String.t() | nil, [String.t()]) :: boolean()
  def allow_extension?(_path, []), do: true
  def allow_extension?(nil, _extensions), do: true

  def allow_extension?(path, extensions) when is_binary(path) and is_list(extensions) do
    not (path |> Path.basename() |> URL.downcase_fast() |> String.ends_with?(extensions))
  end

  @doc false
  @spec allow_extension_fast?(String.t() | nil, map(), [String.t()]) :: boolean()
  def allow_extension_fast?(nil, _ext_map, _fallback), do: true

  def allow_extension_fast?(path, ext_map, []) when is_binary(path) do
    case last_dot_ext(path) do
      nil -> true
      ext -> not Map.has_key?(ext_map, URL.downcase_fast(ext))
    end
  end

  def allow_extension_fast?(path, ext_map, fallback) when is_binary(path) do
    allow_extension_fast?(path, ext_map, []) and allow_extension?(path, fallback)
  end

  @doc """
  Returns `true` when neither the raw string nor its percent-decoded form contains a denied substring.
  """
  @spec allow_substrings?(String.t() | nil, [String.t()] | :binary.cp()) :: boolean()
  def allow_substrings?(_value, []), do: true
  def allow_substrings?(nil, _substrings), do: true

  def allow_substrings?(value, pattern) when is_binary(value) do
    down = URL.downcase_fast(value)

    if :binary.match(down, pattern) != :nomatch do
      false
    else
      case :binary.match(value, "%") do
        :nomatch ->
          true

        _ ->
          decoded = value |> safe_uri_decode() |> URL.downcase_fast()
          :binary.match(decoded, pattern) == :nomatch
      end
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

  @doc false
  @spec any_index_match?(String.t() | nil, [non_neg_integer()], tuple()) :: boolean()
  def any_index_match?(_value, [], _regexes), do: false
  def any_index_match?(nil, _indices, _regexes), do: false

  def any_index_match?(value, [idx | rest], regexes) when is_binary(value) do
    Regex.match?(elem(regexes, idx), value) or any_index_match?(value, rest, regexes)
  end

  @doc false
  @spec allow_by_host?(
          map(),
          map(),
          String.t(),
          String.t() | nil,
          String.t() | nil,
          boolean(),
          boolean(),
          (-> tuple())
        ) :: boolean()
  def allow_by_host?(
        exact_map,
        wildcard_map,
        host,
        path,
        query,
        match_www?,
        default_allow?,
        regexes_fn
      ) do
    case eval_exact(exact_map, host, path, query, match_www?, regexes_fn) do
      {:ok, allowed?} ->
        allowed?

      :none ->
        case eval_wildcard(wildcard_map, host, path, query, regexes_fn) do
          {:ok, allowed?} -> allowed?
          :none -> default_allow?
        end
    end
  end

  @doc false
  @spec resolve(map(), map(), String.t(), boolean(), :allow | :deny, tuple()) :: t()
  def resolve(exact_map, wildcard_map, host, match_www?, default_policy, sources) do
    default_guard = default_guard(default_policy)

    exact_map
    |> resolve_exact(host, match_www?, sources)
    |> resolve_with_fallback(fn -> resolve_wildcard(wildcard_map, host, sources) end)
    |> finalize_guard(default_guard)
  end

  defp default_guard(:allow), do: %__MODULE__{policy: :allow, allow?: true}
  defp default_guard(:deny), do: %__MODULE__{policy: :deny, allow?: false}

  defp eval_exact(exact_map, _host, _path, _query, _match_www?, _regexes_fn)
       when map_size(exact_map) == 0,
       do: :none

  defp eval_exact(exact_map, host, path, query, match_www?, regexes_fn) do
    case eval_entry(Map.get(exact_map, host), path, query, regexes_fn) do
      {:ok, _} = decided ->
        decided

      :none when match_www? ->
        eval_entry(Map.get(exact_map, URL.www_variant(host)), path, query, regexes_fn)

      :none ->
        :none
    end
  end

  defp eval_wildcard(wildcard_map, _host, _path, _query, _regexes_fn)
       when map_size(wildcard_map) == 0,
       do: :none

  defp eval_wildcard(wildcard_map, host, path, query, regexes_fn) do
    eval_wildcard_suffixes(URL.wildcard_suffixes(host), wildcard_map, path, query, regexes_fn)
  end

  defp eval_wildcard_suffixes([], _wildcard_map, _path, _query, _regexes_fn), do: :none

  defp eval_wildcard_suffixes([suffix | rest], wildcard_map, path, query, regexes_fn) do
    case eval_entry(Map.get(wildcard_map, suffix), path, query, regexes_fn) do
      {:ok, _} = decided -> decided
      :none -> eval_wildcard_suffixes(rest, wildcard_map, path, query, regexes_fn)
    end
  end

  defp eval_entry(nil, _path, _query, _regexes_fn), do: :none
  defp eval_entry(:allow, _path, _query, _regexes_fn), do: {:ok, true}
  defp eval_entry(:deny, _path, _query, _regexes_fn), do: {:ok, false}

  defp eval_entry({:allow, dp, dq}, path, query, regexes_fn) do
    regexes = regexes_fn.()
    {:ok, not denied?(path, query, dp, dq, regexes)}
  end

  defp eval_entry({:scoped, ap, dp, dq}, path, query, regexes_fn) do
    regexes = regexes_fn.()
    {:ok, not denied?(path, query, dp, dq, regexes) and any_index_match?(path, ap, regexes)}
  end

  defp eval_entry({:inherit, dp, dq}, path, query, regexes_fn) do
    regexes = regexes_fn.()
    if denied?(path, query, dp, dq, regexes), do: {:ok, false}, else: :none
  end

  defp denied?(path, query, dp, dq, regexes) do
    any_index_match?(path, dp, regexes) or any_index_match?(query, dq, regexes)
  end

  defp resolve_exact(exact_map, _host, _match_www?, _sources)
       when map_size(exact_map) == 0,
       do: :none

  defp resolve_exact(exact_map, host, false, sources) do
    entry_to_result(Map.get(exact_map, host), sources)
  end

  defp resolve_exact(exact_map, host, true, sources) do
    exact_map
    |> Map.get(host)
    |> entry_to_result(sources)
    |> resolve_with_fallback(fn ->
      entry_to_result(Map.get(exact_map, URL.www_variant(host)), sources)
    end)
  end

  defp resolve_wildcard(wildcard_map, _host, _sources) when map_size(wildcard_map) == 0, do: :none

  defp resolve_wildcard(wildcard_map, host, sources) do
    resolve_wildcard_suffixes(URL.wildcard_suffixes(host), wildcard_map, sources)
  end

  defp resolve_wildcard_suffixes([], _wildcard_map, _sources), do: :none

  defp resolve_wildcard_suffixes([suffix | rest], wildcard_map, sources) do
    wildcard_map
    |> Map.get(suffix)
    |> entry_to_result(sources)
    |> resolve_with_fallback(fn -> resolve_wildcard_suffixes(rest, wildcard_map, sources) end)
  end

  defp entry_to_result(nil, _sources), do: :none
  defp entry_to_result(:allow, _sources), do: {:ok, %__MODULE__{policy: :allow, allow?: true}}
  defp entry_to_result(:deny, _sources), do: {:ok, %__MODULE__{policy: :deny, allow?: false}}

  defp entry_to_result({:allow, dp, dq}, sources) do
    {:ok,
     %__MODULE__{
       policy: :allow,
       allow?: true,
       deny_paths: resolve_sources(dp, sources),
       deny_queries: resolve_sources(dq, sources)
     }}
  end

  defp entry_to_result({:scoped, ap, dp, dq}, sources) do
    {:ok,
     %__MODULE__{
       policy: :scoped,
       allow?: true,
       allow_paths: resolve_sources(ap, sources),
       deny_paths: resolve_sources(dp, sources),
       deny_queries: resolve_sources(dq, sources)
     }}
  end

  defp entry_to_result({:inherit, dp, dq}, sources) do
    {:inherit, resolve_sources(dp, sources), resolve_sources(dq, sources)}
  end

  defp resolve_with_fallback({:ok, _} = found, _fallback_fn), do: found
  defp resolve_with_fallback(:none, fallback_fn), do: fallback_fn.()

  defp resolve_with_fallback({:inherit, dp, dq}, fallback_fn) do
    case fallback_fn.() do
      {:ok, guard} -> {:ok, merge_denies(guard, dp, dq)}
      {:inherit, dp2, dq2} -> {:inherit, Enum.uniq(dp ++ dp2), Enum.uniq(dq ++ dq2)}
      :none -> {:inherit, dp, dq}
    end
  end

  defp finalize_guard({:ok, guard}, _default_guard), do: guard
  defp finalize_guard({:inherit, dp, dq}, default_guard), do: merge_denies(default_guard, dp, dq)
  defp finalize_guard(:none, default_guard), do: default_guard

  defp resolve_sources(indices, sources), do: Enum.map(indices, &elem(sources, &1))

  defp merge_denies(%__MODULE__{} = guard, deny_paths, deny_queries) do
    %__MODULE__{
      guard
      | deny_paths: Enum.uniq(deny_paths ++ guard.deny_paths),
        deny_queries: Enum.uniq(deny_queries ++ guard.deny_queries)
    }
  end

  defp last_dot_ext(path) do
    base = Path.basename(path)

    case Path.extname(base) do
      "" -> if String.starts_with?(base, "."), do: base, else: nil
      ext -> ext
    end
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
