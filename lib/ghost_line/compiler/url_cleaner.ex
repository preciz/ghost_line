defmodule GhostLine.Compiler.URLCleaner do
  @moduledoc false

  alias GhostLine.Compiler.RegexTable
  alias GhostLine.Ruleset
  alias GhostLine.URL

  @doc false
  def generate(%Ruleset{} = ruleset, regex_index, opts) do
    match_www? = Keyword.fetch!(opts, :match_www_url_cleaning?)

    exact_hosts =
      ruleset.hosts
      |> Map.values()
      |> Enum.filter(&has_url_rules?/1)
      |> Enum.sort_by(& &1.host)

    wildcards =
      ruleset.wildcards
      |> Map.values()
      |> Enum.filter(&has_url_rules?/1)
      |> Enum.sort_by(& &1.host)

    all_query_groups =
      (exact_hosts ++ wildcards)
      |> Enum.with_index()

    query_index = Map.new(all_query_groups, fn {rule, idx} -> {{rule.kind, rule.host}, idx} end)

    query_matchers =
      for {group, index} <- all_query_groups, group.query_prefixes != [] do
        param_matcher(
          query_name(index),
          group.query_prefixes,
          quote(do: __gl_drop_global_query_param__(param))
        )
      end

    quote do
      @doc """
      Cleans a URL string or `{url, %URI{}}` pair according to compiled rules.

      Returns `{cleaned_url, cleaned_uri}` while preserving original query value encoding.
      """
      @spec clean_url(String.t()) :: {String.t(), URI.t()}
      def clean_url(url) when is_binary(url), do: clean_url(url, URI.parse(url))

      @spec clean_url(String.t(), URI.t()) :: {String.t(), URI.t()}
      def clean_url(url, %URI{} = uri) when is_binary(url) do
        {url, uri} = clean_query(url, uri)
        clean_path(url, uri)
      end

      @doc """
      Cleans query parameters according to global, host, and wildcard rules.
      """
      @spec clean_query(String.t(), URI.t()) :: {String.t(), URI.t()}
      def clean_query(url, %URI{query: nil} = uri), do: {url, uri}

      def clean_query(url, %URI{host: host, path: path} = uri) do
        reject? = __gl_query_param_cleaner__(URL.normalize_host(host), path)
        URL.apply_query_cleaner(url, uri, reject?)
      end

      @doc """
      Applies global and host path, fragment, and scoped query operations.
      """
      @spec clean_path(String.t(), URI.t()) :: {String.t(), URI.t()}
      def clean_path(url, %URI{} = uri) do
        {url, uri} = __gl_clean_global_path__(url, uri)
        __gl_clean_host_path__(url, uri, URL.normalize_host(uri.host))
      end

      unquote(
        param_matcher(:__gl_drop_global_query_param__, ruleset.global.query_prefixes, false)
      )

      unquote_splicing(query_matchers)
      unquote(global_path_fn(ruleset.global.operations, regex_index))
      unquote(query_dispatch(exact_hosts, wildcards, query_index, match_www?))
      unquote(path_dispatch(exact_hosts, wildcards, regex_index, match_www?))
    end
  end

  defp has_url_rules?(rule) do
    rule.query_prefixes != [] or rule.keep != [] or rule.operations != []
  end

  defp param_matcher(name, prefixes, fallback) do
    param = Macro.var(if(fallback == false, do: :_param, else: :param), __MODULE__)

    clauses =
      Enum.map(prefixes, fn
        "" ->
          quote(do: defp(unquote(name)(""), do: true))

        prefix ->
          quote(do: defp(unquote(name)(unquote(prefix) <> _rest), do: true))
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

  # -- Query dispatch: exact -> (optional www) -> wildcard -> global --

  defp query_dispatch(exact, wildcards, query_index, match_www?) do
    wildcard_ast = query_wildcard_ast(wildcards, query_index)
    exact_ast = query_exact_ast(exact, query_index, wildcards != [], match_www?)

    quote do
      unquote(exact_ast)
      unquote(wildcard_ast)
    end
  end

  defp query_exact_ast([], _query_index, true, _match_www?) do
    quote do
      defp __gl_query_param_cleaner__(host, path) when is_binary(host),
        do: __gl_query_fallback__(host, path)

      defp __gl_query_param_cleaner__(_host, _path), do: &__gl_drop_global_query_param__/1
    end
  end

  defp query_exact_ast([], _query_index, false, _match_www?) do
    quote do
      defp __gl_query_param_cleaner__(_host, _path), do: &__gl_drop_global_query_param__/1
    end
  end

  defp query_exact_ast(exact, query_index, has_wildcards?, match_www?) do
    exact_clauses = query_exact_clauses(exact, query_index)

    fallback_call =
      if has_wildcards?,
        do: quote(do: __gl_query_fallback__(host, path)),
        else: quote(do: &__gl_drop_global_query_param__/1)

    www_step = query_www_step(match_www?, fallback_call)

    quote do
      unquote(query_entry_ast(www_step))
      unquote_splicing(exact_clauses)
      defp __gl_query_exact__(_host, _path), do: :none
    end
  end

  defp query_wildcard_ast([], _query_index), do: quote(do: nil)

  defp query_wildcard_ast(wildcards, query_index) do
    wildcard_clauses = query_wildcard_clauses(wildcards, query_index)

    quote do
      unquote(query_wildcard_loop_ast())
      unquote_splicing(wildcard_clauses)
      defp __gl_query_wildcard__(_suffix, _path), do: :none
    end
  end

  defp query_exact_clauses(exact, query_index) do
    Enum.map(exact, fn group ->
      path = Macro.var(if(group.keep == [], do: :_path, else: :path), __MODULE__)
      idx = Map.fetch!(query_index, {:host, group.host})

      quote do
        defp __gl_query_exact__(unquote(group.host), unquote(path)),
          do: {:ok, unquote(query_capture(group, idx))}
      end
    end)
  end

  defp query_wildcard_clauses(wildcards, query_index) do
    Enum.map(wildcards, fn group ->
      path = Macro.var(if(group.keep == [], do: :_path, else: :path), __MODULE__)
      idx = Map.fetch!(query_index, {:host_wildcard, group.host})

      quote do
        defp __gl_query_wildcard__(unquote(group.host), unquote(path)),
          do: {:ok, unquote(query_capture(group, idx))}
      end
    end)
  end

  defp query_www_step(true, fallback_call) do
    quote do
      case __gl_query_exact__(URL.www_variant(host), path) do
        {:ok, fun} -> fun
        :none -> unquote(fallback_call)
      end
    end
  end

  defp query_www_step(false, fallback_call), do: fallback_call

  defp query_entry_ast(www_step) do
    quote do
      defp __gl_query_param_cleaner__(host, path) when is_binary(host) do
        case __gl_query_exact__(host, path) do
          {:ok, fun} -> fun
          :none -> unquote(www_step)
        end
      end

      defp __gl_query_param_cleaner__(_host, _path), do: &__gl_drop_global_query_param__/1
    end
  end

  defp query_wildcard_loop_ast do
    quote do
      defp __gl_query_fallback__(host, path) do
        case __gl_query_wildcard_lookup__(URL.wildcard_suffixes(host), path) do
          {:ok, fun} -> fun
          :none -> &__gl_drop_global_query_param__/1
        end
      end

      defp __gl_query_wildcard_lookup__([], _path), do: :none

      defp __gl_query_wildcard_lookup__([suffix | rest], path) do
        case __gl_query_wildcard__(suffix, path) do
          {:ok, fun} -> {:ok, fun}
          :none -> __gl_query_wildcard_lookup__(rest, path)
        end
      end
    end
  end

  # -- Path dispatch: exact -> (optional www) -> wildcard -> passthrough --

  defp path_dispatch(exact, wildcards, regex_index, match_www?) do
    exact_ops = Enum.filter(exact, &(&1.operations != []))
    wildcard_ops = Enum.filter(wildcards, &(&1.operations != []))

    exact_ast = path_exact_ast(exact_ops, regex_index, wildcard_ops != [], match_www?)
    wildcard_ast = path_wildcard_ast(wildcard_ops, regex_index)

    quote do
      unquote(exact_ast)
      unquote(wildcard_ast)
    end
  end

  defp path_exact_ast([], _regex_index, true, _match_www?) do
    quote do
      defp __gl_clean_host_path__(url, uri, host) when is_binary(host),
        do: __gl_path_fallback__(host, url, uri)

      defp __gl_clean_host_path__(url, uri, _host), do: {url, uri}
    end
  end

  defp path_exact_ast([], _regex_index, false, _match_www?) do
    quote do
      defp __gl_clean_host_path__(url, uri, _host), do: {url, uri}
    end
  end

  defp path_exact_ast(exact_ops, regex_index, has_wildcards?, match_www?) do
    exact_clauses = path_clauses(:__gl_path_exact__, exact_ops, regex_index)

    fallback_call =
      if has_wildcards?,
        do: quote(do: __gl_path_fallback__(host, url, uri)),
        else: quote(do: {url, uri})

    quote do
      unquote(path_entry_ast(path_www_step(match_www?, fallback_call)))
      unquote_splicing(exact_clauses)
      defp __gl_path_exact__(_host, _url, _uri), do: :none
    end
  end

  defp path_wildcard_ast([], _regex_index), do: quote(do: nil)

  defp path_wildcard_ast(wildcard_ops, regex_index) do
    wildcard_clauses = path_clauses(:__gl_path_wildcard__, wildcard_ops, regex_index)

    quote do
      unquote(path_wildcard_loop_ast())
      unquote_splicing(wildcard_clauses)
      defp __gl_path_wildcard__(_suffix, _url, _uri), do: :none
    end
  end

  defp path_clauses(fn_name, groups, regex_index) do
    Enum.map(groups, fn group ->
      quote do
        defp unquote(fn_name)(unquote(group.host), url, %URI{} = uri) do
          {:ok, unquote(path_body(group.operations, regex_index))}
        end
      end
    end)
  end

  defp path_www_step(true, fallback_call) do
    quote do
      case __gl_path_exact__(URL.www_variant(host), url, uri) do
        {:ok, res} -> res
        :none -> unquote(fallback_call)
      end
    end
  end

  defp path_www_step(false, fallback_call), do: fallback_call

  defp path_entry_ast(www_step) do
    quote do
      defp __gl_clean_host_path__(url, uri, host) when is_binary(host) do
        case __gl_path_exact__(host, url, uri) do
          {:ok, res} -> res
          :none -> unquote(www_step)
        end
      end

      defp __gl_clean_host_path__(url, uri, _host), do: {url, uri}
    end
  end

  defp path_wildcard_loop_ast do
    quote do
      defp __gl_path_fallback__(host, url, uri) do
        case __gl_path_wildcard_lookup__(URL.wildcard_suffixes(host), url, uri) do
          {:ok, res} -> res
          :none -> {url, uri}
        end
      end

      defp __gl_path_wildcard_lookup__([], _url, _uri), do: :none

      defp __gl_path_wildcard_lookup__([suffix | rest], url, uri) do
        case __gl_path_wildcard__(suffix, url, uri) do
          {:ok, res} -> {:ok, res}
          :none -> __gl_path_wildcard_lookup__(rest, url, uri)
        end
      end
    end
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

  defp path_step({:drop_query_params_on_path, selector, prefixes}, _regex_index) do
    {pattern, guard} =
      case selector do
        {:prefix, prefix} -> {quote(do: unquote(prefix) <> _rest), true}
        {:paths, paths} -> {quote(do: path), quote(do: path in unquote(paths))}
      end

    clauses =
      Enum.flat_map(prefixes, fn param_prefix ->
        {:fn, _, clauses} = quote(do: fn unquote(param_prefix) <> _rest -> true end)
        clauses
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
    regex_call = RegexTable.lookup(regex_index, regex)

    quote do
      cleaned =
        case cleaned do
          %URI{path: nil} ->
            cleaned

          %URI{path: path} ->
            %URI{cleaned | path: Regex.replace(unquote(regex_call), path, unquote(replacement))}
        end
    end
  end

  defp query_name(index), do: String.to_atom("__gl_drop_host_#{index}_query_param__")

  defp query_capture(group, index) do
    name =
      if group.query_prefixes == [], do: :__gl_drop_global_query_param__, else: query_name(index)

    if group.keep == [] do
      quote(do: &unquote(name)(&1))
    else
      clauses =
        for {:keep_query_params, selector, prefixes} <- group.keep,
            prefix <- prefixes,
            clause <- keep_clause(selector, prefix),
            do: clause

      {:fn, _, fallback} = quote(do: fn param -> unquote(name)(param) end)
      {:fn, [], clauses ++ fallback}
    end
  end

  defp keep_clause(selector, prefix) do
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

    {:fn, _, clauses} = quote(do: fn unquote(prefix) <> _rest when unquote(guard) -> false end)
    clauses
  end
end
