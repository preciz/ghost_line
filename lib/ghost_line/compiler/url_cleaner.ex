defmodule GhostLine.Compiler.URLCleaner do
  @moduledoc false

  alias GhostLine.Compiler.PatternTable
  alias GhostLine.Lookup
  alias GhostLine.Ruleset
  alias GhostLine.URL

  @doc false
  def generate(%Ruleset{} = ruleset, regex_index, opts) do
    match_www? = Keyword.fetch!(opts, :match_www_url_cleaning?)

    query_exact = build_query_map(ruleset.hosts)
    query_wildcard = build_query_map(ruleset.wildcards)
    path_exact = build_path_map(ruleset.hosts, regex_index)
    path_wildcard = build_path_map(ruleset.wildcards, regex_index)

    runtime_data =
      %{}
      |> maybe_put_map(:query_exact, query_exact)
      |> maybe_put_map(:query_wildcard, query_wildcard)
      |> maybe_put_map(:path_exact, path_exact)
      |> maybe_put_map(:path_wildcard, path_wildcard)

    has_query? = map_size(query_exact) > 0 or map_size(query_wildcard) > 0
    has_path? = map_size(path_exact) > 0 or map_size(path_wildcard) > 0

    ast =
      quote do
        unquote(public_api_ast())

        unquote(
          param_matcher(:__gl_drop_global_query_param__, ruleset.global.query_matchers, false)
        )

        unquote(global_path_fn(ruleset.global.operations, regex_index))
        unquote(query_dispatch_ast(has_query?, match_www?))
        unquote(path_dispatch_ast(has_path?, match_www?))
      end

    {runtime_data, ast}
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
    compiled_ops = Enum.map(operations, &compile_path_op(&1, regex_index))

    regexes_ast =
      if Enum.any?(compiled_ops, &match?({:rewrite_path, _, _}, &1)) do
        quote(do: __gl_runtime__().regexes)
      else
        quote(do: {})
      end

    quote do
      defp __gl_clean_global_path__(url, %URI{} = uri) do
        URL.apply_path_ops(url, uri, unquote(Macro.escape(compiled_ops)), unquote(regexes_ast))
      end
    end
  end

  defp query_dispatch_ast(false, _match_www?) do
    quote do
      defp __gl_query_param_cleaner__(_host, _path), do: &__gl_drop_global_query_param__/1
    end
  end

  defp query_dispatch_ast(true, match_www?) do
    quote do
      defp __gl_query_param_cleaner__(host, path) when is_binary(host) do
        rt = __gl_runtime__()

        case Lookup.fetch(rt.query_exact, rt.query_wildcard, host, unquote(match_www?)) do
          {:ok, spec} -> URL.host_query_rejecter(spec, path, &__gl_drop_global_query_param__/1)
          :error -> &__gl_drop_global_query_param__/1
        end
      end

      defp __gl_query_param_cleaner__(_host, _path), do: &__gl_drop_global_query_param__/1
    end
  end

  defp path_dispatch_ast(false, _match_www?) do
    quote do
      defp __gl_clean_host_path__(url, uri, _host), do: {url, uri}
    end
  end

  defp path_dispatch_ast(true, match_www?) do
    quote do
      defp __gl_clean_host_path__(url, uri, host) when is_binary(host) do
        rt = __gl_runtime__()

        case Lookup.fetch(rt.path_exact, rt.path_wildcard, host, unquote(match_www?)) do
          {:ok, ops} -> URL.apply_path_ops(url, uri, ops, rt.regexes)
          :error -> {url, uri}
        end
      end

      defp __gl_clean_host_path__(url, uri, _host), do: {url, uri}
    end
  end

  defp build_query_map(host_rules) do
    for {host, rule} <- host_rules,
        rule.query_matchers != [] or rule.preserve != [],
        into: %{} do
      {host, compile_query_spec(rule)}
    end
  end

  defp compile_query_spec(rule) do
    {drop_empty?, exact_params, prefixes} = split_matchers(rule.query_matchers)

    preserve =
      Enum.map(rule.preserve, fn {:preserve_query_params, selector, params} ->
        {compile_selector(selector), Map.from_keys(params, true)}
      end)

    %{
      drop_empty?: drop_empty?,
      exact_params: exact_params,
      prefixes: prefixes,
      preserve: preserve
    }
  end

  defp build_path_map(host_rules, regex_index) do
    for {host, rule} <- host_rules, rule.operations != [], into: %{} do
      {host, Enum.map(rule.operations, &compile_path_op(&1, regex_index))}
    end
  end

  defp compile_path_op(:drop_fragment, _regex_index), do: :drop_fragment

  defp compile_path_op({:truncate_query_at, marker}, _regex_index),
    do: {:truncate_query_at, marker}

  defp compile_path_op({:rewrite_path, regex, replacement}, regex_index) do
    {:rewrite_path, PatternTable.index(regex_index, regex), replacement}
  end

  defp compile_path_op({:drop_query_params_on_path, selector, matchers}, _regex_index) do
    {_drop_empty?, exact_params, prefixes} = split_matchers(matchers)
    {:drop_query_params_on_path, compile_selector(selector), exact_params, prefixes}
  end

  defp split_matchers(matchers) do
    Enum.reduce(matchers, {false, %{}, []}, fn
      :empty, {_empty?, exact, prefixes} ->
        {true, exact, prefixes}

      {:param, name}, {empty?, exact, prefixes} ->
        {empty?, Map.put(exact, name, true), prefixes}

      {:prefix, prefix}, {empty?, exact, prefixes} ->
        {empty?, exact, [prefix | prefixes]}
    end)
    |> then(fn {empty?, exact, prefixes} -> {empty?, exact, Enum.reverse(prefixes)} end)
  end

  defp compile_selector(:all), do: :all
  defp compile_selector({:prefix, prefix}), do: {:prefix, prefix}
  defp compile_selector({:paths, paths}), do: {:paths, Map.from_keys(paths, true)}

  defp maybe_put_map(acc, _key, map) when map_size(map) == 0, do: acc
  defp maybe_put_map(acc, key, map), do: Map.put(acc, key, map)
end
