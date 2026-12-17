defmodule GhostLine.Compiler.Guards do
  @moduledoc false

  alias GhostLine.Compiler.RegexTable
  alias GhostLine.Guard
  alias GhostLine.Ruleset
  alias GhostLine.Ruleset.{Global, HostRule}
  alias GhostLine.URL

  @doc false
  def generate(%Ruleset{} = ruleset, regex_index, opts) do
    match_www? = Keyword.fetch!(opts, :match_www_guards?)
    default_allow? = Keyword.fetch!(opts, :default_allow?)

    exact_guards =
      ruleset.hosts
      |> Map.values()
      |> Enum.filter(&has_guard_rules?/1)
      |> Enum.sort_by(& &1.host)

    wildcard_guards =
      ruleset.wildcards
      |> Map.values()
      |> Enum.filter(&has_guard_rules?/1)
      |> Enum.sort_by(& &1.host)

    allowed_exact_hosts =
      exact_guards
      |> Enum.filter(&host_allowed?/1)
      |> Enum.map(& &1.host)

    allowed_wildcards =
      wildcard_guards
      |> Enum.filter(&host_allowed?/1)
      |> Enum.map(&("*." <> &1.host))

    quote do
      unquote(allow_url_api_ast(ruleset.global, regex_index))

      unquote(
        host_guard_api_ast(
          default_allow?,
          allowed_exact_hosts,
          allowed_wildcards,
          exact_guards != [] or wildcard_guards != []
        )
      )

      unquote(host_guard_lookup(exact_guards, wildcard_guards, match_www?))

      unquote(
        host_allow_dispatch(
          exact_guards,
          wildcard_guards,
          regex_index,
          match_www?,
          default_allow?
        )
      )
    end
  end

  defp allow_url_api_ast(global, regex_index) do
    {has_global_checks?, global_ast} = global_check_ast(global, regex_index)

    allow_body =
      if has_global_checks? do
        quote do
          allow_global_url?(uri) and
            __gl_allow_by_host__(URL.normalize_host(host), path, query)
        end
      else
        quote do
          _ = uri
          __gl_allow_by_host__(URL.normalize_host(host), path, query)
        end
      end

    quote do
      @doc """
      Returns `true` when the URL passes global filters and host crawl guards.
      """
      @spec allow_url?(String.t() | URI.t()) :: boolean()
      def allow_url?(url) when is_binary(url), do: url |> URI.parse() |> allow_url?()

      def allow_url?(%URI{scheme: scheme, host: host, path: path, query: query} = uri)
          when scheme in ["http", "https"] and is_binary(host) do
        unquote(allow_body)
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

  defp host_guard_api_ast(default_allow?, allowed_exact_hosts, allowed_wildcards, has_guards?) do
    host_guard_body =
      if has_guards? do
        quote do
          case __gl_guard_lookup__(URL.normalize_host(host)) do
            {:ok, guard} -> guard
            :none -> %Guard{allow?: unquote(default_allow?), allow_all?: unquote(default_allow?)}
          end
        end
      else
        quote do
          _ = host
          %Guard{allow?: unquote(default_allow?), allow_all?: unquote(default_allow?)}
        end
      end

    quote do
      @doc """
      Returns the resolved `%GhostLine.Guard{}` struct for a host.
      """
      @spec host_guard(String.t() | nil) :: Guard.t()
      def host_guard(host) when is_binary(host) do
        unquote(host_guard_body)
      end

      def host_guard(_host), do: %Guard{allow?: false}

      @doc """
      Returns all compiled exact hosts that are allowed to be crawled.
      """
      @spec allowed_hosts() :: [String.t()]
      def allowed_hosts, do: unquote(allowed_exact_hosts)

      @doc """
      Returns all compiled wildcard hosts (`"*.domain.tld"`) that are allowed to be crawled.
      """
      @spec wildcard_hosts() :: [String.t()]
      def wildcard_hosts, do: unquote(allowed_wildcards)
    end
  end

  defp has_guard_rules?(%HostRule{} = rule) do
    rule.allow_all? or rule.deny_all? or rule.allow_paths != [] or
      rule.deny_paths != [] or rule.deny_queries != []
  end

  defp host_allowed?(%HostRule{deny_all?: true}), do: false
  defp host_allowed?(%HostRule{allow_all?: true}), do: true
  defp host_allowed?(%HostRule{allow_paths: [_ | _]}), do: true
  defp host_allowed?(%HostRule{}), do: false

  defp guard_struct(%HostRule{} = rule) do
    %Guard{
      allow?: host_allowed?(rule),
      allow_all?: rule.allow_all?,
      deny_all?: rule.deny_all?,
      allow_paths: Enum.map(rule.allow_paths, & &1.source),
      deny_paths: Enum.map(rule.deny_paths, & &1.source),
      deny_queries: Enum.map(rule.deny_queries, & &1.source)
    }
  end

  defp global_check_ast(%Global{} = global, regex_index) do
    checks =
      []
      |> maybe_add(global.deny_extensions != [], fn ->
        quote(do: Guard.allow_extension?(uri.path, unquote(global.deny_extensions)))
      end)
      |> maybe_add(global.deny_url_fragments != [], fn ->
        quote do
          Guard.allow_fragments?(uri.path, unquote(global.deny_url_fragments)) and
            Guard.allow_fragments?(uri.query, unquote(global.deny_url_fragments))
        end
      end)
      |> maybe_add(global.deny_query_prefixes != [], fn ->
        quote(do: Guard.allow_query_prefixes?(uri.query, unquote(global.deny_query_prefixes)))
      end)
      |> maybe_add(global.max_path_segments != nil, fn ->
        quote(do: Guard.allow_segments?(uri.path, unquote(global.max_path_segments)))
      end)
      |> maybe_add(global.allow_path_years != nil, fn ->
        %{min: min_year, max_future_years: max_future} = global.allow_path_years
        quote(do: Guard.allow_path_years?(uri.path, unquote(min_year), unquote(max_future)))
      end)
      |> maybe_add(global.deny_paths != [], fn ->
        calls = Enum.map(global.deny_paths, &RegexTable.lookup(regex_index, &1))
        quote(do: not Guard.any_match?(uri.path, [unquote_splicing(calls)]))
      end)
      |> maybe_add(global.deny_queries != [], fn ->
        calls = Enum.map(global.deny_queries, &RegexTable.lookup(regex_index, &1))
        quote(do: not Guard.any_match?(uri.query, [unquote_splicing(calls)]))
      end)

    case checks do
      [] ->
        {false, quote(do: def(allow_global_url?(%URI{}), do: true))}

      [first | rest] ->
        expr =
          Enum.reduce(rest, first, fn check, acc -> quote(do: unquote(acc) and unquote(check)) end)

        {true, quote(do: def(allow_global_url?(%URI{} = uri), do: unquote(expr)))}
    end
  end

  defp maybe_add(list, false, _fun), do: list
  defp maybe_add(list, true, fun), do: list ++ [fun.()]

  defp host_guard_lookup([], [], _match_www?), do: quote(do: nil)

  defp host_guard_lookup([], wildcards, _match_www?) do
    wildcard_clauses = guard_struct_clauses(:__gl_guard_wildcard__, wildcards)

    quote do
      defp __gl_guard_lookup__(host),
        do: __gl_guard_wildcard_lookup__(URL.wildcard_suffixes(host))

      unquote(guard_wildcard_loop_ast())
      unquote_splicing(wildcard_clauses)
      defp __gl_guard_wildcard__(_suffix), do: :none
    end
  end

  defp host_guard_lookup(exact, [], match_www?) do
    exact_clauses = guard_struct_clauses(:__gl_guard_exact__, exact)

    quote do
      unquote(guard_lookup_entry_ast(guard_www_step(match_www?, :none)))
      unquote_splicing(exact_clauses)
      defp __gl_guard_exact__(_host), do: :none
    end
  end

  defp host_guard_lookup(exact, wildcards, match_www?) do
    exact_clauses = guard_struct_clauses(:__gl_guard_exact__, exact)
    wildcard_clauses = guard_struct_clauses(:__gl_guard_wildcard__, wildcards)
    fallback = quote(do: __gl_guard_wildcard_lookup__(URL.wildcard_suffixes(host)))

    quote do
      unquote(guard_lookup_entry_ast(guard_www_step(match_www?, fallback)))
      unquote(guard_wildcard_loop_ast())
      unquote_splicing(exact_clauses)
      defp __gl_guard_exact__(_host), do: :none
      unquote_splicing(wildcard_clauses)
      defp __gl_guard_wildcard__(_suffix), do: :none
    end
  end

  defp guard_struct_clauses(fn_name, rules) do
    Enum.map(rules, fn rule ->
      quote do
        defp unquote(fn_name)(unquote(rule.host)),
          do: {:ok, unquote(Macro.escape(guard_struct(rule)))}
      end
    end)
  end

  defp guard_www_step(true, fallback) do
    quote do
      case __gl_guard_exact__(URL.www_variant(host)) do
        {:ok, guard} -> {:ok, guard}
        :none -> unquote(fallback)
      end
    end
  end

  defp guard_www_step(false, fallback), do: fallback

  defp guard_lookup_entry_ast(www_step) do
    quote do
      defp __gl_guard_lookup__(host) do
        case __gl_guard_exact__(host) do
          {:ok, guard} -> {:ok, guard}
          :none -> unquote(www_step)
        end
      end
    end
  end

  defp guard_wildcard_loop_ast do
    quote do
      defp __gl_guard_wildcard_lookup__([]), do: :none

      defp __gl_guard_wildcard_lookup__([suffix | rest]) do
        case __gl_guard_wildcard__(suffix) do
          {:ok, guard} -> {:ok, guard}
          :none -> __gl_guard_wildcard_lookup__(rest)
        end
      end
    end
  end

  defp host_allow_dispatch([], [], _regex_index, _match_www?, default_allow?) do
    quote do
      defp __gl_allow_by_host__(_host, _path, _query), do: unquote(default_allow?)
    end
  end

  defp host_allow_dispatch([], wildcards, regex_index, _match_www?, default_allow?) do
    wildcard_clauses = Enum.map(wildcards, &allow_clause(:__gl_allow_wildcard__, &1, regex_index))

    quote do
      defp __gl_allow_by_host__(host, path, query),
        do: __gl_allow_wildcard_fallback__(host, path, query)

      unquote(allow_wildcard_loop_ast(default_allow?))
      unquote_splicing(wildcard_clauses)
      defp __gl_allow_wildcard__(_suffix, _path, _query), do: :none
    end
  end

  defp host_allow_dispatch(exact, [], regex_index, match_www?, default_allow?) do
    exact_clauses = Enum.map(exact, &allow_clause(:__gl_allow_exact__, &1, regex_index))

    quote do
      unquote(allow_entry_ast(allow_www_step(match_www?, default_allow?)))
      unquote_splicing(exact_clauses)
      defp __gl_allow_exact__(_host, _path, _query), do: :none
    end
  end

  defp host_allow_dispatch(exact, wildcards, regex_index, match_www?, default_allow?) do
    exact_clauses = Enum.map(exact, &allow_clause(:__gl_allow_exact__, &1, regex_index))
    wildcard_clauses = Enum.map(wildcards, &allow_clause(:__gl_allow_wildcard__, &1, regex_index))
    fallback = quote(do: __gl_allow_wildcard_fallback__(host, path, query))

    quote do
      unquote(allow_entry_ast(allow_www_step(match_www?, fallback)))
      unquote(allow_wildcard_loop_ast(default_allow?))
      unquote_splicing(exact_clauses)
      defp __gl_allow_exact__(_host, _path, _query), do: :none
      unquote_splicing(wildcard_clauses)
      defp __gl_allow_wildcard__(_suffix, _path, _query), do: :none
    end
  end

  defp allow_www_step(true, fallback) do
    quote do
      case __gl_allow_exact__(URL.www_variant(host), path, query) do
        {:ok, allowed?} -> allowed?
        :none -> unquote(fallback)
      end
    end
  end

  defp allow_www_step(false, fallback), do: fallback

  defp allow_entry_ast(www_step) do
    quote do
      defp __gl_allow_by_host__(host, path, query) do
        case __gl_allow_exact__(host, path, query) do
          {:ok, allowed?} -> allowed?
          :none -> unquote(www_step)
        end
      end
    end
  end

  defp allow_wildcard_loop_ast(default_allow?) do
    quote do
      defp __gl_allow_wildcard_fallback__(host, path, query) do
        case __gl_allow_wildcard_lookup__(URL.wildcard_suffixes(host), path, query) do
          {:ok, allowed?} -> allowed?
          :none -> unquote(default_allow?)
        end
      end

      defp __gl_allow_wildcard_lookup__([], _path, _query), do: :none

      defp __gl_allow_wildcard_lookup__([suffix | rest], path, query) do
        case __gl_allow_wildcard__(suffix, path, query) do
          {:ok, allowed?} -> {:ok, allowed?}
          :none -> __gl_allow_wildcard_lookup__(rest, path, query)
        end
      end
    end
  end

  defp allow_clause(fn_name, %HostRule{deny_all?: true, host: host}, _regex_index) do
    quote do
      defp unquote(fn_name)(unquote(host), _path, _query), do: {:ok, false}
    end
  end

  defp allow_clause(fn_name, %HostRule{} = rule, regex_index) do
    uses_path? = rule.allow_paths != [] or rule.deny_paths != []
    uses_query? = rule.deny_queries != []
    path_var = Macro.var(if(uses_path?, do: :path, else: :_path), __MODULE__)
    query_var = Macro.var(if(uses_query?, do: :query, else: :_query), __MODULE__)

    body = allow_body(rule, regex_index)

    quote do
      defp unquote(fn_name)(unquote(rule.host), unquote(path_var), unquote(query_var)) do
        {:ok, unquote(body)}
      end
    end
  end

  defp allow_body(%HostRule{allow_all?: true} = rule, regex_index) do
    deny_checks = deny_checks(rule, regex_index)

    case deny_checks do
      [] -> true
      expr -> expr
    end
  end

  defp allow_body(%HostRule{allow_paths: []} = _rule, _regex_index), do: false

  defp allow_body(%HostRule{allow_paths: allow_paths} = rule, regex_index) do
    allow_calls = Enum.map(allow_paths, &RegexTable.lookup(regex_index, &1))
    allow_expr = quote(do: Guard.any_match?(path, [unquote_splicing(allow_calls)]))

    case deny_checks(rule, regex_index) do
      [] -> allow_expr
      deny_expr -> quote(do: unquote(deny_expr) and unquote(allow_expr))
    end
  end

  defp deny_checks(rule, regex_index) do
    checks =
      []
      |> maybe_add(rule.deny_paths != [], fn ->
        calls = Enum.map(rule.deny_paths, &RegexTable.lookup(regex_index, &1))
        quote(do: not Guard.any_match?(path, [unquote_splicing(calls)]))
      end)
      |> maybe_add(rule.deny_queries != [], fn ->
        calls = Enum.map(rule.deny_queries, &RegexTable.lookup(regex_index, &1))
        quote(do: not Guard.any_match?(query, [unquote_splicing(calls)]))
      end)

    case checks do
      [] -> []
      [only] -> only
      [a, b] -> quote(do: unquote(a) and unquote(b))
    end
  end
end
