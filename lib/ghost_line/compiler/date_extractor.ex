defmodule GhostLine.Compiler.DateExtractor do
  @moduledoc false

  alias GhostLine.Compiler.RegexTable
  alias GhostLine.Date, as: DateHelpers
  alias GhostLine.Date.JSON, as: JSONRule
  alias GhostLine.Date.ScriptList
  alias GhostLine.Ruleset
  alias GhostLine.URL

  @doc false
  def generate(%Ruleset{} = ruleset, regex_index, opts) do
    match_www? = Keyword.fetch!(opts, :match_www_dates?)
    min_year = Keyword.fetch!(opts, :min_date_year)

    exact =
      ruleset.hosts
      |> Map.values()
      |> Enum.filter(&(&1.date_rules != []))
      |> Enum.sort_by(& &1.host)

    wildcards =
      ruleset.wildcards
      |> Map.values()
      |> Enum.filter(&(&1.date_rules != []))
      |> Enum.sort_by(& &1.host)

    if exact == [] and wildcards == [] do
      quote do
        @doc """
        Extracts a publication `Date` from a parsed HTML tree and URL using compiled date rules.
        """
        @spec extract_date(term(), String.t() | URI.t() | nil) :: Date.t() | nil
        def extract_date(_html_tree, _url), do: nil
      end
    else
      generate_dispatch(exact, wildcards, regex_index, match_www?, min_year)
    end
  end

  defp generate_dispatch(exact, wildcards, regex_index, match_www?, min_year) do
    exact_clauses = Enum.map(exact, &host_clause(:__gl_date_exact__, &1, regex_index, min_year))

    wildcard_clauses =
      Enum.map(wildcards, &host_clause(:__gl_date_wildcard__, &1, regex_index, min_year))

    body = date_lookup_body(exact != [], wildcards != [], match_www?)

    quote do
      unquote(date_entry_ast(body))
      unquote(date_exact_ast(exact_clauses))
      unquote(date_wildcard_ast(wildcard_clauses))
    end
  end

  defp date_lookup_body(true, true, true) do
    quote do
      __gl_date_exact__(normalized, path, html_tree) ||
        __gl_date_exact__(URL.www_variant(normalized), path, html_tree) ||
        __gl_date_wildcard_lookup__(URL.wildcard_suffixes(normalized), path, html_tree)
    end
  end

  defp date_lookup_body(true, true, false) do
    quote do
      __gl_date_exact__(normalized, path, html_tree) ||
        __gl_date_wildcard_lookup__(URL.wildcard_suffixes(normalized), path, html_tree)
    end
  end

  defp date_lookup_body(true, false, true) do
    quote do
      __gl_date_exact__(normalized, path, html_tree) ||
        __gl_date_exact__(URL.www_variant(normalized), path, html_tree)
    end
  end

  defp date_lookup_body(true, false, false) do
    quote(do: __gl_date_exact__(normalized, path, html_tree))
  end

  defp date_lookup_body(false, true, _match_www?) do
    quote(do: __gl_date_wildcard_lookup__(URL.wildcard_suffixes(normalized), path, html_tree))
  end

  defp date_exact_ast([]), do: quote(do: nil)

  defp date_exact_ast(exact_clauses) do
    quote do
      unquote_splicing(exact_clauses)
      defp __gl_date_exact__(_host, _path, _html_tree), do: nil
    end
  end

  defp date_wildcard_ast([]), do: quote(do: nil)

  defp date_wildcard_ast(wildcard_clauses) do
    quote do
      unquote(date_wildcard_loop_ast())
      unquote_splicing(wildcard_clauses)
      defp __gl_date_wildcard__(_suffix, _path, _html_tree), do: nil
    end
  end

  defp date_entry_ast(body) do
    quote do
      @doc """
      Extracts a publication `Date` from a parsed HTML tree and URL using compiled date rules.
      """
      @spec extract_date(term(), String.t() | URI.t() | nil) :: Date.t() | nil
      def extract_date(html_tree, url) when is_binary(url) do
        extract_date(html_tree, URI.parse(url))
      end

      def extract_date(html_tree, %URI{host: host, path: path}) when is_binary(host) do
        normalized = URL.normalize_host(host)
        unquote(body)
      end

      def extract_date(_html_tree, _url), do: nil
    end
  end

  defp date_wildcard_loop_ast do
    quote do
      defp __gl_date_wildcard_lookup__([], _path, _html_tree), do: nil

      defp __gl_date_wildcard_lookup__([suffix | rest], path, html_tree) do
        __gl_date_wildcard__(suffix, path, html_tree) ||
          __gl_date_wildcard_lookup__(rest, path, html_tree)
      end
    end
  end

  defp host_clause(fn_name, host_rule, regex_index, min_year) do
    rules = host_rule.date_rules

    uses_path? =
      Enum.any?(rules, fn rule ->
        rule.prefix != nil or Map.get(rule, :path_pattern) != nil or
          Map.get(rule, :id_path_pattern) != nil or rule.type == :script_list
      end)

    path = Macro.var(if(uses_path?, do: :path, else: :_path), __MODULE__)

    body =
      rules
      |> Enum.reverse()
      |> Enum.reduce(nil, fn rule, fallback ->
        call = rule_call(rule, regex_index, min_year)

        if fallback == nil do
          call
        else
          quote(do: unquote(call) || unquote(fallback))
        end
      end)

    quote do
      defp unquote(fn_name)(unquote(host_rule.host), unquote(path), html_tree) do
        unquote(body)
      end
    end
  end

  defp rule_call(%{type: :script_list} = rule, regex_index, min_year) do
    entry_call = RegexTable.lookup(regex_index, rule.entry_pattern)
    path_call = RegexTable.lookup(regex_index, rule.path_pattern)

    quote do
      ScriptList.date(
        html_tree,
        path,
        unquote(Macro.escape(rule.config)),
        unquote(entry_call),
        unquote(path_call),
        unquote(min_year)
      )
    end
  end

  defp rule_call(%{type: :json} = rule, regex_index, min_year) do
    id_pattern_ast =
      if rule.id_path_pattern do
        RegexTable.lookup(regex_index, rule.id_path_pattern)
      else
        nil
      end

    quote do
      JSONRule.date(
        unquote(target_tree(rule.config.selectors)),
        path,
        unquote(Macro.escape(rule.config)),
        unquote(id_pattern_ast),
        unquote(min_year)
      )
    end
    |> wrap_path_guards(rule.prefix, rule.path_pattern, regex_index)
  end

  defp rule_call(%{type: :selector} = rule, regex_index, min_year) do
    value_pattern_ast =
      if rule.value_pattern do
        RegexTable.lookup(regex_index, rule.value_pattern)
      else
        nil
      end

    quote do
      DateHelpers.extract(
        unquote(target_tree(rule.selectors)),
        unquote(Macro.escape(rule.selectors)),
        unquote(rule.attribute),
        unquote(Macro.escape(rule.format)),
        unquote(value_pattern_ast),
        unquote(min_year)
      )
    end
    |> wrap_path_guards(rule.prefix, rule.path_pattern, regex_index)
  end

  defp target_tree(selectors) do
    if Enum.all?(selectors, &head_selector?/1) do
      quote(do: DateHelpers.head_tree(html_tree))
    else
      quote(do: html_tree)
    end
  end

  defp head_selector?(%{__struct__: Floki.Selector, type: "head"}), do: true
  defp head_selector?(_other), do: false

  defp wrap_path_guards(call, nil, nil, _regex_index), do: call

  defp wrap_path_guards(call, nil, pattern, regex_index) do
    regex_call = RegexTable.lookup(regex_index, pattern)

    quote do
      if is_binary(path) and Regex.match?(unquote(regex_call), path) do
        unquote(call)
      end
    end
  end

  defp wrap_path_guards(call, prefix, nil, _regex_index) do
    quote do
      case path do
        unquote(prefix) <> _rest -> unquote(call)
        _ -> nil
      end
    end
  end

  defp wrap_path_guards(call, prefix, pattern, regex_index) do
    regex_call = RegexTable.lookup(regex_index, pattern)

    quote do
      case path do
        unquote(prefix) <> _rest ->
          if Regex.match?(unquote(regex_call), path) do
            unquote(call)
          end

        _ ->
          nil
      end
    end
  end
end
