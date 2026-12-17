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
  @spec lookup(t(), Regex.t()) :: Macro.t()
  def lookup(table, %Regex{} = regex) do
    idx = index(table, regex)
    quote(do: elem(__gl_regexes__(), unquote(idx)))
  end

  @doc false
  @spec generate([Regex.t()], [String.t()]) :: Macro.t()
  def generate([], []) do
    quote do
      defp __gl_regexes__, do: {}
    end
  end

  def generate(regexes, substrings) do
    entries = Enum.map(regexes, &key/1)
    version = :erlang.md5(:erlang.term_to_binary({entries, substrings}))

    regex_inits =
      Enum.map(entries, fn {source, opts} ->
        quote(do: Regex.compile!(unquote(source), unquote(opts)))
      end)

    substrings_init = substrings_init_ast(substrings)

    quote do
      @on_load :__gl_load_patterns__

      @doc false
      def __gl_load_patterns__ do
        case :persistent_term.get({__MODULE__, :ghost_line_patterns}, nil) do
          {unquote(version), _regexes, _cp} ->
            :ok

          _ ->
            :persistent_term.put(
              {__MODULE__, :ghost_line_patterns},
              {unquote(version), __gl_compile_regexes__(), unquote(substrings_init)}
            )
        end
      end

      defp __gl_compile_regexes__, do: {unquote_splicing(regex_inits)}

      defp __gl_regexes__ do
        case :persistent_term.get({__MODULE__, :ghost_line_patterns}, nil) do
          {unquote(version), patterns, _cp} -> patterns
          _ -> __gl_compile_regexes__()
        end
      end

      unquote(substrings_fn_ast(version, substrings))
    end
  end

  defp substrings_init_ast([]), do: nil

  defp substrings_init_ast(substrings),
    do: quote(do: :binary.compile_pattern(unquote(substrings)))

  defp substrings_fn_ast(_version, []), do: quote(do: nil)

  defp substrings_fn_ast(version, substrings) do
    quote do
      defp __gl_deny_substrings_pattern__ do
        case :persistent_term.get({__MODULE__, :ghost_line_patterns}, nil) do
          {unquote(version), _regexes, cp} -> cp
          _ -> :binary.compile_pattern(unquote(substrings))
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

  defp key(%Regex{source: source, opts: opts}), do: {source, opts}
end
