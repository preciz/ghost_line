defmodule GhostLine.Compiler.Guards do
  @moduledoc false

  alias GhostLine.Compiler.PatternTable
  alias GhostLine.Guard
  alias GhostLine.Ruleset
  alias GhostLine.Ruleset.{Global, HostRule}
  alias GhostLine.URL

  @doc false
  def generate(%Ruleset{} = ruleset, regex_index, regex_sources, opts) do
    match_www? = Keyword.fetch!(opts, :match_www_guards?)
    default_policy = Keyword.fetch!(opts, :default_policy)
    default_allow? = default_policy == :allow

    exact_map = build_guard_map(ruleset.hosts, regex_index)
    wildcard_map = build_guard_map(ruleset.wildcards, regex_index)
    has_guards? = map_size(exact_map) > 0 or map_size(wildcard_map) > 0
    has_allowed_exact? = Enum.any?(exact_map, fn {_h, entry} -> entry_allowed?(entry) end)
    has_allowed_wildcards? = Enum.any?(wildcard_map, fn {_h, entry} -> entry_allowed?(entry) end)

    {has_global_checks?, global_ast} = global_check_ast(ruleset.global, regex_index)

    allow_host_expr = allow_host_ast(has_guards?, match_www?, default_allow?)
    allow_url_body = allow_url_body_ast(allow_host_expr, has_global_checks?)
    host_guard_body = host_guard_body_ast(has_guards?, match_www?, default_policy, default_allow?)

    runtime_data =
      %{}
      |> maybe_put_map(:guard_exact, exact_map)
      |> maybe_put_map(:guard_wildcard, wildcard_map)
      |> maybe_put_tuple(:regex_sources, has_guards?, regex_sources)

    ast =
      quote do
        unquote(allow_url_api_ast(allow_url_body, global_ast))

        unquote(
          host_guard_api_ast(
            host_guard_body,
            has_allowed_exact?,
            has_allowed_wildcards?
          )
        )
      end

    {runtime_data, ast}
  end

  defp maybe_put_map(acc, _key, map) when map_size(map) == 0, do: acc
  defp maybe_put_map(acc, key, map), do: Map.put(acc, key, map)

  defp maybe_put_tuple(acc, _key, false, _tuple), do: acc
  defp maybe_put_tuple(acc, _key, true, tuple) when tuple_size(tuple) == 0, do: acc
  defp maybe_put_tuple(acc, key, true, tuple), do: Map.put(acc, key, tuple)

  defp entry_allowed?(:allow), do: true
  defp entry_allowed?({:allow, _, _}), do: true
  defp entry_allowed?({:scoped, _, _, _}), do: true
  defp entry_allowed?(_other), do: false

  defp allow_host_ast(true, match_www?, default_allow?) do
    quote do
      rt = __gl_runtime__()

      Guard.allow_by_host?(
        rt.guard_exact,
        rt.guard_wildcard,
        URL.normalize_host(host),
        path,
        query,
        unquote(match_www?),
        unquote(default_allow?),
        rt.regexes
      )
    end
  end

  defp allow_host_ast(false, _match_www?, default_allow?) do
    quote do
      _ = {host, path, query}
      unquote(default_allow?)
    end
  end

  defp allow_url_body_ast(allow_host_expr, true),
    do: quote(do: unquote(allow_host_expr) and allow_global_url?(uri))

  defp allow_url_body_ast(allow_host_expr, false) do
    quote do
      _ = uri
      unquote(allow_host_expr)
    end
  end

  defp host_guard_body_ast(true, match_www?, default_policy, _default_allow?) do
    quote do
      rt = __gl_runtime__()

      Guard.resolve(
        rt.guard_exact,
        rt.guard_wildcard,
        URL.normalize_host(host),
        unquote(match_www?),
        unquote(default_policy),
        rt.regex_sources
      )
    end
  end

  defp host_guard_body_ast(false, _match_www?, default_policy, default_allow?) do
    default_guard = %Guard{policy: default_policy, allow?: default_allow?}

    quote do
      _ = host
      unquote(Macro.escape(default_guard))
    end
  end

  defp allow_url_api_ast(allow_url_body, global_ast) do
    quote do
      @doc """
      Returns `true` when the URL passes host crawl guards and global filters.
      """
      @spec allow_url?(String.t() | URI.t()) :: boolean()
      def allow_url?(url) when is_binary(url), do: url |> URI.parse() |> allow_url?()

      def allow_url?(%URI{scheme: scheme, host: host, path: path, query: query} = uri)
          when scheme in ["http", "https"] and is_binary(host) do
        unquote(allow_url_body)
      end

      def allow_url?(%URI{}), do: false

      @doc """
      Returns `true` when the URL passes all compiled global filters.
      """
      @spec allow_global_url?(String.t() | URI.t()) :: boolean()
      def allow_global_url?(url) when is_binary(url),
        do: url |> URI.parse() |> allow_global_url?()

      unquote(global_ast)
    end
  end

  defp host_guard_api_ast(host_guard_body, has_allowed_hosts?, has_wildcards?) do
    allowed_hosts_body =
      if has_allowed_hosts?, do: quote(do: __gl_runtime__().allowed_hosts), else: []

    wildcard_hosts_body =
      if has_wildcards?, do: quote(do: __gl_runtime__().wildcard_hosts), else: []

    quote do
      @doc """
      Returns the resolved `%GhostLine.Guard{}` struct for a host.
      """
      @spec host_guard(String.t() | nil) :: Guard.t()
      def host_guard(host) when is_binary(host), do: unquote(host_guard_body)
      def host_guard(_host), do: %Guard{policy: :deny, allow?: false}

      @doc """
      Returns all compiled exact hosts that are allowed to be crawled.
      """
      @spec allowed_hosts() :: [String.t()]
      def allowed_hosts, do: unquote(allowed_hosts_body)

      @doc """
      Returns all compiled wildcard hosts (`"*.domain.tld"`) that are allowed to be crawled.
      """
      @spec wildcard_hosts() :: [String.t()]
      def wildcard_hosts, do: unquote(wildcard_hosts_body)
    end
  end

  defp build_guard_map(host_rules, regex_index) do
    for {_host, %HostRule{} = rule} <- host_rules, has_guard_rules?(rule), into: %{} do
      {rule.host, encode_entry(rule, regex_index)}
    end
  end

  defp encode_entry(%HostRule{policy: :deny}, _regex_index), do: :deny

  defp encode_entry(%HostRule{allow_paths: [_ | _]} = rule, regex_index) do
    {
      :scoped,
      regex_indices(rule.allow_paths, regex_index),
      regex_indices(rule.deny_paths, regex_index),
      regex_indices(rule.deny_queries, regex_index)
    }
  end

  defp encode_entry(%HostRule{policy: :allow, deny_paths: [], deny_queries: []}, _regex_index),
    do: :allow

  defp encode_entry(%HostRule{policy: :allow} = rule, regex_index) do
    {
      :allow,
      regex_indices(rule.deny_paths, regex_index),
      regex_indices(rule.deny_queries, regex_index)
    }
  end

  defp encode_entry(%HostRule{policy: nil, allow_paths: []} = rule, regex_index) do
    {
      :inherit,
      regex_indices(rule.deny_paths, regex_index),
      regex_indices(rule.deny_queries, regex_index)
    }
  end

  defp regex_indices(regexes, regex_index) do
    Enum.map(regexes, &PatternTable.index(regex_index, &1))
  end

  defp has_guard_rules?(%HostRule{} = rule) do
    rule.policy != nil or rule.allow_paths != [] or
      rule.deny_paths != [] or rule.deny_queries != []
  end

  defp global_check_ast(%Global{} = global, regex_index) do
    {ext_map, ext_fallback} = split_extensions(global.deny_extensions)
    deny_path_idxs = regex_indices(global.deny_paths, regex_index)
    deny_query_idxs = regex_indices(global.deny_queries, regex_index)
    has_substrings? = global.deny_substrings != []
    has_regexes? = deny_path_idxs != [] or deny_query_idxs != []
    uses_rt? = has_substrings? or has_regexes?

    checks =
      []
      |> maybe_add(global.deny_extensions != [], fn ->
        quote do
          Guard.allow_extension_fast?(
            uri.path,
            unquote(Macro.escape(ext_map)),
            unquote(ext_fallback)
          )
        end
      end)
      |> maybe_add(has_substrings?, fn ->
        quote do
          cp = rt.deny_cp
          Guard.allow_substrings?(uri.path, cp) and Guard.allow_substrings?(uri.query, cp)
        end
      end)
      |> maybe_add(global.max_path_segments != nil, fn ->
        quote(do: Guard.allow_segments?(uri.path, unquote(global.max_path_segments)))
      end)
      |> maybe_add(has_regexes?, fn ->
        global_regex_check(deny_path_idxs, deny_query_idxs)
      end)

    case checks do
      [] ->
        {false, quote(do: def(allow_global_url?(%URI{}), do: true))}

      [first | rest] ->
        expr =
          Enum.reduce(rest, first, fn check, acc ->
            quote(do: unquote(acc) and unquote(check))
          end)

        body = wrap_runtime_binding(expr, uses_rt?)
        {true, quote(do: def(allow_global_url?(%URI{} = uri), do: unquote(body)))}
    end
  end

  defp wrap_runtime_binding(expr, false), do: expr

  defp wrap_runtime_binding(expr, true) do
    quote do
      rt = __gl_runtime__()
      unquote(expr)
    end
  end

  defp global_regex_check(dp, []) do
    quote(do: not Guard.any_index_match?(uri.path, unquote(dp), rt.regexes))
  end

  defp global_regex_check([], dq) do
    quote(do: not Guard.any_index_match?(uri.query, unquote(dq), rt.regexes))
  end

  defp global_regex_check(dp, dq) do
    quote do
      not Guard.any_index_match?(uri.path, unquote(dp), rt.regexes) and
        not Guard.any_index_match?(uri.query, unquote(dq), rt.regexes)
    end
  end

  defp split_extensions(extensions) do
    {simple, fallback} = Enum.split_with(extensions, &simple_extension?/1)
    {Map.from_keys(simple, true), fallback}
  end

  defp simple_extension?("." <> rest) when rest != "" do
    not String.contains?(rest, [".", "/"])
  end

  defp simple_extension?(_other), do: false

  defp maybe_add(list, false, _fun), do: list
  defp maybe_add(list, true, fun), do: list ++ [fun.()]
end
