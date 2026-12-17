defmodule GhostLine.Compiler.URLCleaner do
  @moduledoc false

  alias GhostLine.Compiler.PatternTable
  alias GhostLine.Lookup
  alias GhostLine.Ruleset
  alias GhostLine.URL

  @doc false
  def generate(%Ruleset{} = ruleset, regex_index, opts) do
    match_www? = Keyword.fetch!(opts, :match_www_url_cleaning?)

    query_groups = collect_groups(ruleset, &has_query_rules?/1)
    path_groups = collect_groups(ruleset, &(&1.operations != []))

    quote do
      unquote(public_api_ast())

      unquote(
        param_matcher(:__gl_drop_global_query_param__, ruleset.global.query_matchers, false)
      )

      unquote_splicing(host_query_matchers(query_groups))
      unquote(global_path_fn(ruleset.global.operations, regex_index))
      unquote(query_dispatch_ast(query_groups, match_www?))
      unquote(path_dispatch_ast(path_groups, regex_index, match_www?))
    end
  end

  defp host_query_matchers(query_groups) do
    for {group, idx} <- query_groups, group.query_matchers != [] do
      param_matcher(
        query_name(idx),
        group.query_matchers,
        quote(do: __gl_drop_global_query_param__(param))
      )
    end
  end

  defp public_api_ast do
    quote do
      @doc """
      Cleans a URL string or `{url, %URI{}}` pair according to compiled rules.

      Returns `{cleaned_url, cleaned_uri}` while preserving original query value encoding.
      """
      @spec clean_url(String.t()) :: {String.t(), URI.t()}
      def clean_url(url) when is_binary(url), do: clean_url(url, URI.parse(url))

      @spec clean_url(String.t(), URI.t()) :: {String.t(), URI.t()}
      def clean_url(url, %URI{} = uri) when is_binary(url) do
        normalized_host = URL.normalize_host(uri.host)
        {url, uri} = __gl_clean_query__(url, uri, normalized_host)
        __gl_clean_path__(url, uri, normalized_host)
      end

      @doc """
      Cleans query parameters according to global, host, and wildcard rules.
      """
      @spec clean_query(String.t(), URI.t()) :: {String.t(), URI.t()}
      def clean_query(url, %URI{query: nil} = uri), do: {url, uri}

      def clean_query(url, %URI{host: host} = uri) do
        __gl_clean_query__(url, uri, URL.normalize_host(host))
      end

      @doc """
      Applies global and host path, fragment, and scoped query operations.
      """
      @spec clean_path(String.t(), URI.t()) :: {String.t(), URI.t()}
      def clean_path(url, %URI{host: host} = uri) do
        __gl_clean_path__(url, uri, URL.normalize_host(host))
      end

      defp __gl_clean_query__(url, %URI{query: nil} = uri, _host), do: {url, uri}

      defp __gl_clean_query__(url, %URI{path: path} = uri, host) do
        reject? = __gl_query_param_cleaner__(host, path)
        URL.apply_query_cleaner(url, uri, reject?)
      end

      defp __gl_clean_path__(url, %URI{} = uri, host) do
        {url, uri} = __gl_clean_global_path__(url, uri)
        __gl_clean_host_path__(url, uri, host)
      end
    end
  end

  defp collect_groups(ruleset, filter_fn) do
    exact =
      ruleset.hosts
      |> Map.values()
      |> Enum.filter(filter_fn)
      |> Enum.sort_by(& &1.host)

    wildcards =
      ruleset.wildcards
      |> Map.values()
      |> Enum.filter(filter_fn)
      |> Enum.sort_by(& &1.host)

    Enum.with_index(exact ++ wildcards)
  end

  defp split_id_maps(indexed_groups) do
    exact =
      for {group, idx} <- indexed_groups, group.kind == :host, into: %{}, do: {group.host, idx}

    wildcards =
      for {group, idx} <- indexed_groups,
          group.kind == :host_wildcard,
          into: %{},
          do: {group.host, idx}

    {exact, wildcards}
  end

  defp has_query_rules?(rule) do
    rule.query_matchers != [] or rule.preserve != []
  end

  defp param_matcher(name, matchers, fallback) do
    param = Macro.var(if(fallback == false, do: :_param, else: :param), __MODULE__)

    clauses =
      Enum.flat_map(matchers, fn
        :empty ->
          [quote(do: defp(unquote(name)(""), do: true))]

        {:param, param_name} ->
          [
            quote(do: defp(unquote(name)(unquote(param_name)), do: true)),
            quote(do: defp(unquote(name)(unquote(param_name <> "=") <> _rest), do: true))
          ]

        {:prefix, prefix} ->
          [quote(do: defp(unquote(name)(unquote(prefix) <> _rest), do: true))]
      end)

    quote do
      unquote_splicing(clauses)
      defp unquote(name)(unquote(param)), do: unquote(fallback)
    end
  end

  defp global_path_fn([], _regex_index) do
    quote do
      defp __gl_clean_global_path__(url, uri), do: {url, uri}
    end
  end

  defp global_path_fn(operations, regex_index) do
    quote do
      defp __gl_clean_global_path__(url, %URI{} = uri) do
        unquote(path_body(operations, regex_index))
      end
    end
  end

  defp query_dispatch_ast([], _match_www?) do
    quote do
      defp __gl_query_param_cleaner__(_host, _path), do: &__gl_drop_global_query_param__/1
    end
  end

  defp query_dispatch_ast(query_groups, match_www?) do
    {exact_map, wildcard_map} = split_id_maps(query_groups)

    clauses =
      Enum.map(query_groups, fn {group, idx} ->
        path = Macro.var(if(uses_preserve_path?(group), do: :path, else: :_path), __MODULE__)

        quote do
          defp __gl_query_cleaner_by_id__(unquote(idx), unquote(path)),
            do: unquote(query_capture(group, idx))
        end
      end)

    quote do
      @__gl_query_exact__ unquote(Macro.escape(exact_map))
      @__gl_query_wildcard__ unquote(Macro.escape(wildcard_map))

      defp __gl_query_param_cleaner__(host, path) when is_binary(host) do
        case Lookup.fetch(@__gl_query_exact__, @__gl_query_wildcard__, host, unquote(match_www?)) do
          {:ok, idx} -> __gl_query_cleaner_by_id__(idx, path)
          :error -> &__gl_drop_global_query_param__/1
        end
      end

      defp __gl_query_param_cleaner__(_host, _path), do: &__gl_drop_global_query_param__/1

      unquote_splicing(clauses)
    end
  end

  defp path_dispatch_ast([], _regex_index, _match_www?) do
    quote do
      defp __gl_clean_host_path__(url, uri, _host), do: {url, uri}
    end
  end

  defp path_dispatch_ast(path_groups, regex_index, match_www?) do
    {exact_map, wildcard_map} = split_id_maps(path_groups)

    clauses =
      Enum.map(path_groups, fn {group, idx} ->
        quote do
          defp __gl_apply_path_ops__(unquote(idx), url, %URI{} = uri) do
            unquote(path_body(group.operations, regex_index))
          end
        end
      end)

    quote do
      @__gl_path_exact__ unquote(Macro.escape(exact_map))
      @__gl_path_wildcard__ unquote(Macro.escape(wildcard_map))

      defp __gl_clean_host_path__(url, uri, host) when is_binary(host) do
        case Lookup.fetch(@__gl_path_exact__, @__gl_path_wildcard__, host, unquote(match_www?)) do
          {:ok, idx} -> __gl_apply_path_ops__(idx, url, uri)
          :error -> {url, uri}
        end
      end

      defp __gl_clean_host_path__(url, uri, _host), do: {url, uri}

      unquote_splicing(clauses)
    end
  end

  defp uses_preserve_path?(group) do
    Enum.any?(group.preserve, fn {:preserve_query_params, selector, _params} ->
      selector != :all
    end)
  end

  defp path_body(operations, regex_index) do
    steps = Enum.map(operations, &path_step(&1, regex_index))

    quote do
      cleaned = uri
      unquote_splicing(steps)
      if cleaned == uri, do: {url, uri}, else: {URI.to_string(cleaned), cleaned}
    end
  end

  defp path_step(:drop_fragment, _regex_index),
    do: quote(do: cleaned = %URI{cleaned | fragment: nil})

  defp path_step({:drop_query_params_on_path, selector, matchers}, _regex_index) do
    {pattern, guard} =
      case selector do
        {:prefix, prefix} -> {quote(do: unquote(prefix) <> _rest), true}
        {:paths, paths} -> {quote(do: path), quote(do: path in unquote(paths))}
      end

    clauses =
      Enum.flat_map(matchers, fn
        {:param, param_name} ->
          {:fn, _, c1} = quote(do: fn unquote(param_name) -> true end)
          {:fn, _, c2} = quote(do: fn unquote(param_name <> "=") <> _rest -> true end)
          c1 ++ c2

        {:prefix, param_prefix} ->
          {:fn, _, c} = quote(do: fn unquote(param_prefix) <> _rest -> true end)
          c
      end)

    {:fn, _, fallback} = quote(do: fn _param -> false end)
    reject? = {:fn, [], clauses ++ fallback}

    quote do
      cleaned =
        case cleaned do
          %URI{path: unquote(pattern), query: query} when is_binary(query) and unquote(guard) ->
            %URI{cleaned | query: URL.filter_query(query, unquote(reject?))}

          _ ->
            cleaned
        end
    end
  end

  defp path_step({:truncate_query_at, marker}, _regex_index) do
    quote do
      cleaned = URL.truncate_query_at(cleaned, unquote(marker))
    end
  end

  defp path_step({:rewrite_path, regex, replacement}, regex_index) do
    regex_call = PatternTable.lookup(regex_index, regex)

    quote do
      cleaned =
        case cleaned do
          %URI{path: nil} ->
            cleaned

          %URI{path: path} ->
            re = unquote(regex_call)

            if Regex.match?(re, path) do
              %URI{cleaned | path: Regex.replace(re, path, unquote(replacement))}
            else
              cleaned
            end
        end
    end
  end

  defp query_name(index), do: String.to_atom("__gl_drop_host_#{index}_query_param__")

  defp query_capture(group, index) do
    name =
      if group.query_matchers == [],
        do: :__gl_drop_global_query_param__,
        else: query_name(index)

    if group.preserve == [] do
      quote(do: &unquote(name)(&1))
    else
      clauses =
        for {:preserve_query_params, selector, params} <- group.preserve,
            param_name <- params,
            clause <- preserve_clauses(selector, param_name),
            do: clause

      {:fn, _, fallback} = quote(do: fn param -> unquote(name)(param) end)
      {:fn, [], clauses ++ fallback}
    end
  end

  defp preserve_clauses(:all, param_name) do
    {:fn, _, c1} = quote(do: fn unquote(param_name) -> false end)
    {:fn, _, c2} = quote(do: fn unquote(param_name <> "=") <> _rest -> false end)
    c1 ++ c2
  end

  defp preserve_clauses(selector, param_name) do
    guard =
      case selector do
        {:paths, paths} ->
          quote(do: path in unquote(paths))

        {:prefix, path_prefix} ->
          quote do
            is_binary(path) and byte_size(path) >= unquote(byte_size(path_prefix)) and
              binary_part(path, 0, unquote(byte_size(path_prefix))) == unquote(path_prefix)
          end
      end

    {:fn, _, c1} = quote(do: fn unquote(param_name) when unquote(guard) -> false end)

    {:fn, _, c2} =
      quote(do: fn unquote(param_name <> "=") <> _rest when unquote(guard) -> false end)

    c1 ++ c2
  end
end
