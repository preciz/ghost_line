defmodule GhostLine.Compiler.DateExtractor do
  @moduledoc false

  alias GhostLine.Compiler.PatternTable
  alias GhostLine.Date, as: DateHelpers
  alias GhostLine.Date.JSON, as: JSONRule
  alias GhostLine.Lookup
  alias GhostLine.Ruleset
  alias GhostLine.URL

  @doc false
  def generate(%Ruleset{} = ruleset, regex_index, opts) do
    match_www? = Keyword.fetch!(opts, :match_www_dates?)
    min_year = Keyword.fetch!(opts, :min_date_year)
    allow_future? = Keyword.fetch!(opts, :allow_future_dates?)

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

    groups = Enum.with_index(exact ++ wildcards)

    if groups == [] do
      quote do
        @doc """
        Extracts a publication `Date` from a parsed HTML tree and URL using compiled date rules.
        """
        @spec extract_date(term(), String.t() | URI.t() | nil) :: Date.t() | nil
        def extract_date(_html_tree, _url), do: nil
      end
    else
      generate_dispatch(groups, regex_index, match_www?, min_year, allow_future?)
    end
  end

  defp generate_dispatch(groups, regex_index, match_www?, min_year, allow_future?) do
    exact_map =
      for {rule, idx} <- groups, rule.kind == :host, into: %{}, do: {rule.host, idx}

    wildcard_map =
      for {rule, idx} <- groups, rule.kind == :host_wildcard, into: %{}, do: {rule.host, idx}

    clauses =
      Enum.map(groups, fn {host_rule, idx} ->
        host_clause(idx, host_rule, regex_index, min_year, allow_future?)
      end)

    quote do
      @__gl_date_exact__ unquote(Macro.escape(exact_map))
      @__gl_date_wildcard__ unquote(Macro.escape(wildcard_map))

      @doc """
      Extracts a publication `Date` from a parsed HTML tree and URL using compiled date rules.
      """
      @spec extract_date(term(), String.t() | URI.t() | nil) :: Date.t() | nil
      def extract_date(html_tree, url) when is_binary(url) do
        extract_date(html_tree, URI.parse(url))
      end

      def extract_date(html_tree, %URI{host: host, path: path}) when is_binary(host) do
        Lookup.find_value(
          @__gl_date_exact__,
          @__gl_date_wildcard__,
          URL.normalize_host(host),
          unquote(match_www?),
          fn idx -> __gl_extract_date_by_id__(idx, path, html_tree) end
        )
      end

      def extract_date(_html_tree, _url), do: nil

      unquote_splicing(clauses)
    end
  end

  defp host_clause(idx, host_rule, regex_index, min_year, allow_future?) do
    rules = host_rule.date_rules

    uses_path? =
      Enum.any?(rules, fn rule ->
        rule.prefix != nil or Map.get(rule, :path_pattern) != nil or
          Map.get(rule, :id_path_pattern) != nil
      end)

    path = Macro.var(if(uses_path?, do: :path, else: :_path), __MODULE__)

    body =
      rules
      |> Enum.reverse()
      |> Enum.reduce(nil, fn rule, fallback ->
        call = rule_call(rule, regex_index, min_year, allow_future?)

        if fallback == nil do
          call
        else
          quote(do: unquote(call) || unquote(fallback))
        end
      end)

    quote do
      defp __gl_extract_date_by_id__(unquote(idx), unquote(path), html_tree) do
        unquote(body)
      end
    end
  end

  defp rule_call(%{type: :json} = rule, regex_index, min_year, allow_future?) do
    id_pattern_ast =
      if rule.id_path_pattern do
        PatternTable.lookup(regex_index, rule.id_path_pattern)
      else
        nil
      end

    quote do
      JSONRule.date(
        unquote(target_tree(rule.config.selectors)),
        path,
        unquote(Macro.escape(rule.config)),
        unquote(id_pattern_ast),
        unquote(min_year),
        unquote(allow_future?)
      )
    end
    |> wrap_path_guards(rule.prefix, rule.path_pattern, regex_index)
  end

  defp rule_call(%{type: :selector} = rule, regex_index, min_year, allow_future?) do
    value_pattern_ast =
      if rule.value_pattern do
        PatternTable.lookup(regex_index, rule.value_pattern)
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
        unquote(min_year),
        unquote(allow_future?)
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
    regex_call = PatternTable.lookup(regex_index, pattern)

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
    regex_call = PatternTable.lookup(regex_index, pattern)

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
