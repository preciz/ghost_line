defmodule GhostLine.Compiler.RegexTable do
  @moduledoc false

  alias GhostLine.Ruleset
  alias GhostLine.Ruleset.{Global, HostRule}

  @type t :: %{optional({String.t(), String.t()}) => non_neg_integer()}

  @doc false
  @spec collect(Ruleset.t()) :: {t(), [Regex.t()]}
  def collect(%Ruleset{} = ruleset) do
    regexes =
      (global_regexes(ruleset.global) ++
         host_map_regexes(ruleset.hosts) ++
         host_map_regexes(ruleset.wildcards) ++
         Enum.flat_map(ruleset.contains, &host_rule_regexes/1))
      |> Enum.uniq_by(&key/1)

    index =
      regexes
      |> Enum.with_index()
      |> Map.new(fn {regex, idx} -> {key(regex), idx} end)

    {index, regexes}
  end

  @doc false
  @spec lookup(t(), Regex.t()) :: Macro.t()
  def lookup(index, %Regex{} = regex) do
    idx = Map.fetch!(index, key(regex))
    quote(do: __ghost_line_regex__(unquote(idx)))
  end

  @doc false
  @spec generate([Regex.t()]) :: Macro.t()
  def generate([]), do: quote(do: nil)

  def generate(regexes) do
    version = :erlang.md5(:erlang.term_to_binary(Enum.map(regexes, &key/1)))
    initializers = Enum.map(regexes, &quote(do: Regex.import(unquote(Macro.escape(&1)))))
    fallback_tuple = {:{}, [], Enum.map(regexes, &Macro.escape/1)}

    quote do
      @on_load :__ghost_line_load_regexes__

      @doc false
      def __ghost_line_load_regexes__ do
        case :persistent_term.get({__MODULE__, :ghost_line_regexes}, nil) do
          {unquote(version), _patterns} ->
            :ok

          _ ->
            :persistent_term.put(
              {__MODULE__, :ghost_line_regexes},
              {unquote(version), {unquote_splicing(initializers)}}
            )
        end
      end

      defp __ghost_line_regex__(index) do
        case :persistent_term.get({__MODULE__, :ghost_line_regexes}, nil) do
          {unquote(version), patterns} -> elem(patterns, index)
          _ -> elem(unquote(fallback_tuple), index)
        end
      end
    end
  end

  defp global_regexes(%Global{} = global) do
    op_regexes(global.operations) ++ global.deny_paths ++ global.deny_queries
  end

  defp host_map_regexes(map) do
    map
    |> Map.values()
    |> Enum.sort_by(& &1.host)
    |> Enum.flat_map(&host_rule_regexes/1)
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

  defp date_rule_regexes(%{type: :script_list} = rule) do
    [rule.entry_pattern, rule.path_pattern]
  end

  defp key(%Regex{source: source, opts: opts}), do: {source, opts}
end
