defmodule GhostLine.Compiler.DateExtractor do
  @moduledoc false

  alias GhostLine.Compiler.PatternTable
  alias GhostLine.Date, as: DateHelpers
  alias GhostLine.Lookup
  alias GhostLine.Ruleset
  alias GhostLine.URL

  @doc false
  def generate(%Ruleset{} = ruleset, regex_index, opts) do
    match_www? = Keyword.fetch!(opts, :match_www_dates?)
    min_year = Keyword.fetch!(opts, :min_date_year)
    allow_future? = Keyword.fetch!(opts, :allow_future_dates?)

    exact_map = build_date_map(ruleset.hosts, regex_index)
    wildcard_map = build_date_map(ruleset.wildcards, regex_index)

    if map_size(exact_map) == 0 and map_size(wildcard_map) == 0 do
      {%{},
       quote do
         @doc """
         Extracts a publication `Date` from a parsed HTML tree and URL using compiled date rules.
         """
         @spec extract_date(Floki.html_tree(), String.t() | URI.t() | nil) :: Date.t() | nil
         def extract_date(_html_tree, _url), do: nil
       end}
    else
      data =
        %{}
        |> maybe_put_map(:date_exact, exact_map)
        |> maybe_put_map(:date_wildcard, wildcard_map)

      ast =
        quote do
          @doc """
          Extracts a publication `Date` from a parsed HTML tree and URL using compiled date rules.
          """
          @spec extract_date(Floki.html_tree(), String.t() | URI.t() | nil) :: Date.t() | nil
          def extract_date(html_tree, url) when is_binary(url) do
            extract_date(html_tree, URI.parse(url))
          end

          def extract_date(html_tree, %URI{host: host, path: path}) when is_binary(host) do
            rt = __gl_runtime__()

            Lookup.find_value(
              rt.date_exact,
              rt.date_wildcard,
              URL.normalize_host(host),
              unquote(match_www?),
              fn rules ->
                DateHelpers.extract_from_rules(
                  rules,
                  path,
                  html_tree,
                  rt.regexes,
                  unquote(min_year),
                  unquote(allow_future?)
                )
              end
            )
          end

          def extract_date(_html_tree, _url), do: nil
        end

      {data, ast}
    end
  end

  defp build_date_map(host_rules, regex_index) do
    for {host, rule} <- host_rules, rule.date_rules != [], into: %{} do
      {host, Enum.map(rule.date_rules, &compile_date_rule(&1, regex_index))}
    end
  end

  defp compile_date_rule(%{type: :selector} = rule, regex_index) do
    %{
      type: :selector,
      prefix: rule.prefix,
      path_pattern_idx: maybe_index(rule.path_pattern, regex_index),
      head_only?: Enum.all?(rule.selectors, &head_selector?/1),
      selectors: rule.selectors,
      attribute: rule.attribute,
      format: rule.format,
      value_pattern_idx: maybe_index(rule.value_pattern, regex_index)
    }
  end

  defp compile_date_rule(%{type: :json} = rule, regex_index) do
    %{
      type: :json,
      prefix: rule.prefix,
      path_pattern_idx: maybe_index(rule.path_pattern, regex_index),
      head_only?: Enum.all?(rule.config.selectors, &head_selector?/1),
      config: rule.config,
      id_path_pattern_idx: maybe_index(rule.id_path_pattern, regex_index)
    }
  end

  defp maybe_index(nil, _regex_index), do: nil
  defp maybe_index(regex, regex_index), do: PatternTable.index(regex_index, regex)

  defp head_selector?(%Floki.Selector{type: "head"}), do: true
  defp head_selector?(_other), do: false

  defp maybe_put_map(acc, _key, map) when map_size(map) == 0, do: acc
  defp maybe_put_map(acc, key, map), do: Map.put(acc, key, map)
end
