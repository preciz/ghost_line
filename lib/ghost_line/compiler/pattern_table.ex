defmodule GhostLine.Compiler.PatternTable do
  @moduledoc false

  alias GhostLine.Ruleset
  alias GhostLine.Ruleset.{Global, HostRule}

  @type t :: %{optional({String.t(), String.t()}) => non_neg_integer()}

  @doc false
  @spec collect(Ruleset.t()) :: {t(), [Regex.t()], [String.t()]}
  def collect(%Ruleset{} = ruleset) do
    regexes =
      (global_regexes(ruleset.global) ++
         host_map_regexes(ruleset.hosts) ++
         host_map_regexes(ruleset.wildcards))
      |> Enum.uniq_by(&key/1)

    index =
      regexes
      |> Enum.with_index()
      |> Map.new(fn {regex, idx} -> {key(regex), idx} end)

    {index, regexes, ruleset.global.deny_substrings}
  end

  @doc false
  @spec index(t(), Regex.t()) :: non_neg_integer()
  def index(table, %Regex{} = regex), do: Map.fetch!(table, key(regex))

  @doc false
  @spec runtime_data([Regex.t()], [String.t()]) :: map()
  def runtime_data(regexes, substrings) do
    %{}
    |> maybe_put(:regex_specs, Enum.map(regexes, &key/1))
    |> maybe_put(:deny_substrings, substrings)
  end

  defp maybe_put(map, _key, []), do: map
  defp maybe_put(map, key, values), do: Map.put(map, key, values)

  defp global_regexes(%Global{} = global) do
    op_regexes(global.operations) ++ global.deny_paths ++ global.deny_queries
  end

  defp host_map_regexes(map) do
    map
    |> Enum.reduce([], fn {_host, rule}, acc ->
      case host_rule_regexes(rule) do
        [] -> acc
        regexes -> [{rule.host, regexes} | acc]
      end
    end)
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.flat_map(&elem(&1, 1))
  end

  defp host_rule_regexes(%HostRule{} = rule) do
    op_regexes(rule.operations) ++
      rule.allow_paths ++
      rule.deny_paths ++
      rule.deny_queries ++
      Enum.flat_map(rule.date_rules, &date_rule_regexes/1)
  end

  defp op_regexes(operations) do
    for {:rewrite_path, %Regex{} = regex, _replacement} <- operations, do: regex
  end

  defp date_rule_regexes(%{type: :selector} = rule) do
    Enum.reject([rule.path_pattern, rule.value_pattern], &is_nil/1)
  end

  defp date_rule_regexes(%{type: :json} = rule) do
    Enum.reject([rule.path_pattern, rule.id_path_pattern], &is_nil/1)
  end

  defp key(%Regex{source: source, opts: opts}), do: {source, opts}
end
