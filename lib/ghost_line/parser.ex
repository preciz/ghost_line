defmodule GhostLine.Parser do
  @moduledoc """
  Parses and validates `GhostLine` rule files without evaluating Elixir code.

  Rule files are parsed with `Code.string_to_quoted!/2` and checked strictly
  against the supported literal DSL declarations.
  """

  alias GhostLine.Parser.Date, as: DateParser
  alias GhostLine.Ruleset
  alias GhostLine.Ruleset.{Global, HostRule}

  @date_rule_names [:date_from, :date_from_json, :date_from_script_list]
  @invalid_host_chars [" ", "\t", "\n", "\r", "*", "/", ":", "?", "#"]

  @doc """
  Parses and merges one or more `.exs` rule files into a `%GhostLine.Ruleset{}`.
  """
  @spec parse_files!(String.t() | [String.t()], keyword()) :: Ruleset.t()
  def parse_files!(paths, opts \\ []) do
    date_formats = validate_date_formats!(Keyword.get(opts, :date_formats, %{}))
    expanded = paths |> List.wrap() |> Enum.map(&Path.expand/1)

    if expanded == [] do
      raise ArgumentError, "GhostLine requires at least one rules file path"
    end

    ruleset =
      Enum.reduce(expanded, %Ruleset{files: expanded}, fn path, acc ->
        content = File.read!(path)
        parse_and_merge!(acc, content, path, date_formats)
      end)

    apply_extra_allowed_hosts(ruleset, Keyword.get(opts, :extra_allowed_hosts, []))
  end

  @doc """
  Parses a single rule DSL string into a `%GhostLine.Ruleset{}`.
  """
  @spec parse_string!(String.t(), String.t(), keyword()) :: Ruleset.t()
  def parse_string!(source, file \\ "nofile", opts \\ []) when is_binary(source) do
    date_formats = validate_date_formats!(Keyword.get(opts, :date_formats, %{}))

    %Ruleset{files: []}
    |> parse_and_merge!(source, file, date_formats)
    |> apply_extra_allowed_hosts(Keyword.get(opts, :extra_allowed_hosts, []))
  end

  defp parse_and_merge!(ruleset, source, file, date_formats) do
    groups =
      source
      |> Code.string_to_quoted!(file: file)
      |> expressions()
      |> Enum.flat_map(&parse_group!(&1, file, date_formats))

    validate_unique_in_file!(groups, file)

    Enum.reduce(groups, ruleset, fn group, acc ->
      merge_group!(acc, group, file)
    end)
  end

  defp expressions({:__block__, _, exprs}), do: exprs
  defp expressions(nil), do: []
  defp expressions(expr), do: [expr]

  defp parse_group!({:global, meta, [[do: block]]}, file, date_formats) do
    rules = Enum.map(expressions(block), &parse_global_rule!(&1, file, date_formats))
    [{:global, meta, build_global(rules)}]
  end

  defp parse_group!({:host, meta, [hosts, [do: block]]}, file, date_formats) do
    hosts = List.wrap(hosts)

    if !(hosts != [] and Enum.all?(hosts, &valid_host?/1)) do
      error!(file, meta, "host expects a lowercase literal host or non-empty list of hosts")
    end

    parsed_rules = Enum.map(expressions(block), &parse_host_rule!(&1, file, date_formats))

    Enum.map(hosts, fn host ->
      {:host, meta, build_host_rule(:host, host, parsed_rules, meta, file)}
    end)
  end

  defp parse_group!({:host_wildcard, meta, [wildcards, [do: block]]}, file, date_formats) do
    wildcards = List.wrap(wildcards)

    if !(wildcards != [] and Enum.all?(wildcards, &valid_wildcard?/1)) do
      error!(
        file,
        meta,
        "host_wildcard expects a literal \"*.domain.tld\" string or non-empty list"
      )
    end

    parsed_rules = Enum.map(expressions(block), &parse_host_rule!(&1, file, date_formats))

    Enum.map(wildcards, fn "*." <> suffix ->
      {:host_wildcard, meta, build_host_rule(:host_wildcard, suffix, parsed_rules, meta, file)}
    end)
  end

  defp parse_group!({:host_contains, meta, [substring, [do: block]]}, file, date_formats) do
    if !valid_host?(substring) do
      error!(file, meta, "host_contains expects a non-empty lowercase literal host substring")
    end

    parsed_rules = Enum.map(expressions(block), &parse_contains_rule!(&1, file, date_formats))
    [{:host_contains, meta, build_host_rule(:host_contains, substring, parsed_rules, meta, file)}]
  end

  defp parse_group!({_name, meta, _args}, file, _date_formats) do
    error!(file, meta, "expected a global, host, host_wildcard, or host_contains rule group")
  end

  defp parse_group!(_expr, file, _date_formats) do
    error!(file, [], "expected a rule group")
  end

  defp validate_unique_in_file!(groups, file) do
    Enum.reduce(groups, MapSet.new(), fn {kind, meta, item}, seen ->
      key = group_key(kind, item)

      if MapSet.member?(seen, key) do
        error!(file, meta, "duplicate #{group_label(kind, item)} group")
      end

      MapSet.put(seen, key)
    end)
  end

  defp group_label(:global, _item), do: "global"
  defp group_label(kind, %{host: host}), do: "#{kind} #{inspect(host)}"

  defp group_key(:global, _item), do: :global
  defp group_key(kind, %{host: host}), do: {kind, host}

  # -- Global rules --

  defp parse_global_rule!({kind, meta, [values]}, file, _df)
       when kind in [:drop_query_params, :drop_query_prefixes] do
    parse_query_rule!(kind, values, meta, file)
  end

  defp parse_global_rule!({:drop_empty_query_parts, _meta, []}, _file, _df), do: {:query, [""]}
  defp parse_global_rule!({:drop_fragment, _meta, []}, _file, _df), do: {:op, :drop_fragment}

  defp parse_global_rule!({:rewrite_path, meta, [regex, replacement]}, file, _df)
       when is_binary(replacement) do
    {:op, {:rewrite_path, sigil_regex!(regex, "rewrite_path", meta, file), replacement}}
  end

  defp parse_global_rule!({:deny_extensions, meta, [values]}, file, _df) do
    strings = non_empty_string_list!(values, "deny_extensions", meta, file)
    {:deny_extensions, Enum.map(strings, &String.downcase/1)}
  end

  defp parse_global_rule!({:deny_url_fragments, meta, [values]}, file, _df) do
    strings = non_empty_string_list!(values, "deny_url_fragments", meta, file)
    {:deny_url_fragments, Enum.map(strings, &String.downcase/1)}
  end

  defp parse_global_rule!({:deny_query_prefixes, meta, [values]}, file, _df) do
    {:deny_query_prefixes, non_empty_string_list!(values, "deny_query_prefixes", meta, file)}
  end

  defp parse_global_rule!({:deny_path, meta, [pattern]}, file, _df) do
    {:deny_path, compile_regex!(pattern, "deny_path", meta, file)}
  end

  defp parse_global_rule!({:deny_query, meta, [pattern]}, file, _df) do
    {:deny_query, compile_regex!(pattern, "deny_query", meta, file)}
  end

  defp parse_global_rule!({:max_path_segments, meta, [max]}, file, _df) do
    if is_integer(max) and max > 0 do
      {:max_path_segments, max}
    else
      error!(file, meta, "max_path_segments expects a positive integer")
    end
  end

  defp parse_global_rule!({:allow_path_years, meta, [opts]}, file, _df) when is_list(opts) do
    min_year = Keyword.get(opts, :min)
    max_future = Keyword.get(opts, :max_future_years, 1)

    valid_keys? =
      Keyword.keyword?(opts) and Enum.all?(Keyword.keys(opts), &(&1 in [:min, :max_future_years]))

    if valid_keys? and is_integer(min_year) and is_integer(max_future) and max_future >= 0 do
      {:allow_path_years, %{min: min_year, max_future_years: max_future}}
    else
      error!(
        file,
        meta,
        "allow_path_years expects min: integer and optional max_future_years: non_neg_integer"
      )
    end
  end

  defp parse_global_rule!({name, meta, _args}, file, _df) do
    error!(file, meta, "invalid global rule: #{name}")
  end

  defp parse_global_rule!(_expr, file, _df), do: error!(file, [], "expected a global rule")

  defp build_global(rules) do
    Enum.reduce(rules, %Global{}, fn
      {:query, prefixes}, acc ->
        %{acc | query_prefixes: Enum.uniq(acc.query_prefixes ++ prefixes)}

      {:op, op}, acc ->
        %{acc | operations: acc.operations ++ [op]}

      {:deny_extensions, exts}, acc ->
        %{acc | deny_extensions: Enum.uniq(acc.deny_extensions ++ exts)}

      {:deny_url_fragments, frags}, acc ->
        %{acc | deny_url_fragments: Enum.uniq(acc.deny_url_fragments ++ frags)}

      {:deny_query_prefixes, prefixes}, acc ->
        %{acc | deny_query_prefixes: Enum.uniq(acc.deny_query_prefixes ++ prefixes)}

      {:deny_path, regex}, acc ->
        %{acc | deny_paths: dedup_regexes(acc.deny_paths ++ [regex])}

      {:deny_query, regex}, acc ->
        %{acc | deny_queries: dedup_regexes(acc.deny_queries ++ [regex])}

      {:max_path_segments, max}, acc ->
        %{acc | max_path_segments: max}

      {:allow_path_years, years}, acc ->
        %{acc | allow_path_years: years}
    end)
  end

  # -- Host and wildcard rules --

  defp parse_host_rule!({name, _meta, _args} = expr, file, date_formats)
       when name in @date_rule_names do
    {:date, DateParser.parse_rule!(expr, file, date_formats)}
  end

  defp parse_host_rule!({:allow_all, _meta, []}, _file, _df), do: :allow_all
  defp parse_host_rule!({:deny_all, _meta, []}, _file, _df), do: :deny_all

  defp parse_host_rule!({:allow_path, meta, [pattern]}, file, _df) do
    {:allow_path, compile_regex!(pattern, "allow_path", meta, file)}
  end

  defp parse_host_rule!({:deny_path, meta, [pattern]}, file, _df) do
    {:deny_path, compile_regex!(pattern, "deny_path", meta, file)}
  end

  defp parse_host_rule!({:deny_query, meta, [pattern]}, file, _df) do
    {:deny_query, compile_regex!(pattern, "deny_query", meta, file)}
  end

  defp parse_host_rule!({:tag, meta, [tag]}, file, _df) do
    if is_atom(tag) and not is_nil(tag) and not is_boolean(tag) do
      {:tags, [tag]}
    else
      error!(file, meta, "tag expects a literal atom")
    end
  end

  defp parse_host_rule!({:tags, meta, [tags]}, file, _df) do
    if is_list(tags) and tags != [] and
         Enum.all?(tags, &(is_atom(&1) and not is_nil(&1) and not is_boolean(&1))) do
      {:tags, tags}
    else
      error!(file, meta, "tags expects a non-empty list of literal atoms")
    end
  end

  defp parse_host_rule!({:meta, meta, [key, value_ast]}, file, _df) do
    if !(is_atom(key) and not is_nil(key) and not is_boolean(key)) do
      error!(file, meta, "meta expects a literal atom key")
    end

    {:meta, key, decode_literal!(value_ast, meta, file), meta}
  end

  defp parse_host_rule!(expr, file, _df) do
    parse_url_clean_rule!(expr, file)
  end

  defp parse_contains_rule!(expr, file, _df) do
    parse_url_clean_rule!(expr, file)
  end

  # -- Shared URL cleaning rules --

  defp parse_url_clean_rule!({kind, meta, [values]}, file)
       when kind in [:drop_query_params, :drop_query_prefixes] do
    parse_query_rule!(kind, values, meta, file)
  end

  defp parse_url_clean_rule!({kind, meta, [values, [path_prefix: "/" <> _ = prefix]]}, file)
       when kind in [:drop_query_params, :drop_query_prefixes, :keep_query_params] do
    scoped_query_rule!(kind, values, {:prefix, prefix}, meta, file)
  end

  defp parse_url_clean_rule!({kind, meta, [values, [paths: paths]]}, file)
       when kind in [:drop_query_params, :drop_query_prefixes, :keep_query_params] do
    if !(is_list(paths) and paths != [] and Enum.all?(paths, &match?("/" <> _, &1))) do
      error!(file, meta, "paths expects a non-empty list of literal absolute paths")
    end

    scoped_query_rule!(kind, values, {:paths, paths}, meta, file)
  end

  defp parse_url_clean_rule!({:rewrite_path, meta, [regex, replacement]}, file)
       when is_binary(replacement) do
    {:op, {:rewrite_path, sigil_regex!(regex, "rewrite_path", meta, file), replacement}}
  end

  defp parse_url_clean_rule!({:truncate_query_at, _meta, [marker]}, _file)
       when is_binary(marker) and marker != "" do
    {:op, {:truncate_query_at, marker}}
  end

  defp parse_url_clean_rule!({:drop_fragment, _meta, []}, _file), do: {:op, :drop_fragment}
  defp parse_url_clean_rule!({:drop_empty_query_parts, _meta, []}, _file), do: {:query, [""]}

  defp parse_url_clean_rule!({name, meta, _args}, file) do
    error!(file, meta, "invalid rule: #{name}")
  end

  defp parse_url_clean_rule!(_expr, file), do: error!(file, [], "expected a valid rule")

  defp parse_query_rule!(kind, values, meta, file) do
    strings = non_empty_string_list!(values, Atom.to_string(kind), meta, file)
    prefixes = if kind == :drop_query_params, do: Enum.map(strings, &(&1 <> "=")), else: strings
    {:query, prefixes}
  end

  defp scoped_query_rule!(kind, values, selector, meta, file) do
    matcher = if kind == :drop_query_prefixes, do: kind, else: :drop_query_params
    {:query, prefixes} = parse_query_rule!(matcher, values, meta, file)

    if kind == :keep_query_params do
      {:keep, {:keep_query_params, selector, prefixes}}
    else
      {:op, {:drop_query_params_on_path, selector, prefixes}}
    end
  end

  defp build_host_rule(kind, host, rules, group_meta, file) do
    rule =
      Enum.reduce(rules, %HostRule{kind: kind, host: host}, fn item, acc ->
        apply_host_item!(acc, item, file)
      end)

    if rule.allow_all? and rule.deny_all? do
      error!(file, group_meta, "host #{inspect(host)} cannot declare both allow_all and deny_all")
    end

    %{rule | operations: merge_query_filters(rule.operations)}
  end

  defp apply_host_item!(acc, {:query, prefixes}, _file),
    do: %{acc | query_prefixes: Enum.uniq(acc.query_prefixes ++ prefixes)}

  defp apply_host_item!(acc, {:keep, keep}, _file),
    do: %{acc | keep: acc.keep ++ [keep]}

  defp apply_host_item!(acc, {:op, op}, _file),
    do: %{acc | operations: acc.operations ++ [op]}

  defp apply_host_item!(acc, :allow_all, _file),
    do: %{acc | allow_all?: true}

  defp apply_host_item!(acc, :deny_all, _file),
    do: %{acc | deny_all?: true}

  defp apply_host_item!(acc, {:allow_path, regex}, _file),
    do: %{acc | allow_paths: dedup_regexes(acc.allow_paths ++ [regex])}

  defp apply_host_item!(acc, {:deny_path, regex}, _file),
    do: %{acc | deny_paths: dedup_regexes(acc.deny_paths ++ [regex])}

  defp apply_host_item!(acc, {:deny_query, regex}, _file),
    do: %{acc | deny_queries: dedup_regexes(acc.deny_queries ++ [regex])}

  defp apply_host_item!(acc, {:date, date_rule}, _file),
    do: %{acc | date_rules: acc.date_rules ++ [date_rule]}

  defp apply_host_item!(acc, {:tags, tags}, _file),
    do: %{acc | tags: Enum.uniq(acc.tags ++ tags)}

  defp apply_host_item!(acc, {:meta, key, value, meta}, file) do
    if Map.has_key?(acc.meta, key) do
      error!(file, meta, "duplicate meta key #{inspect(key)} for host #{inspect(acc.host)}")
    end

    %{acc | meta: Map.put(acc.meta, key, value)}
  end

  # -- Merging across multiple files --

  defp merge_group!(ruleset, {:global, _meta, incoming}, _file) do
    %{ruleset | global: merge_global(ruleset.global, incoming)}
  end

  defp merge_group!(ruleset, {:host, meta, incoming}, file) do
    hosts =
      Map.update(ruleset.hosts, incoming.host, incoming, fn existing ->
        merge_host_rules!(existing, incoming, meta, file)
      end)

    %{ruleset | hosts: hosts}
  end

  defp merge_group!(ruleset, {:host_wildcard, meta, incoming}, file) do
    wildcards =
      Map.update(ruleset.wildcards, incoming.host, incoming, fn existing ->
        merge_host_rules!(existing, incoming, meta, file)
      end)

    %{ruleset | wildcards: wildcards}
  end

  defp merge_group!(ruleset, {:host_contains, meta, incoming}, file) do
    contains =
      case Enum.find_index(ruleset.contains, &(&1.host == incoming.host)) do
        nil ->
          ruleset.contains ++ [incoming]

        idx ->
          List.update_at(ruleset.contains, idx, &merge_host_rules!(&1, incoming, meta, file))
      end

    %{ruleset | contains: contains}
  end

  defp merge_global(a, b) do
    %Global{
      query_prefixes: Enum.uniq(a.query_prefixes ++ b.query_prefixes),
      operations: a.operations ++ b.operations,
      deny_extensions: Enum.uniq(a.deny_extensions ++ b.deny_extensions),
      deny_url_fragments: Enum.uniq(a.deny_url_fragments ++ b.deny_url_fragments),
      deny_query_prefixes: Enum.uniq(a.deny_query_prefixes ++ b.deny_query_prefixes),
      deny_paths: dedup_regexes(a.deny_paths ++ b.deny_paths),
      deny_queries: dedup_regexes(a.deny_queries ++ b.deny_queries),
      max_path_segments: b.max_path_segments || a.max_path_segments,
      allow_path_years: b.allow_path_years || a.allow_path_years
    }
  end

  defp merge_host_rules!(a, b, meta, file) do
    allow_all? = a.allow_all? or b.allow_all?
    deny_all? = a.deny_all? or b.deny_all?

    if allow_all? and deny_all? do
      error!(file, meta, "host #{inspect(a.host)} cannot declare both allow_all and deny_all")
    end

    duplicate_meta = Map.keys(a.meta) -- (Map.keys(a.meta) -- Map.keys(b.meta))

    if duplicate_meta != [] do
      error!(
        file,
        meta,
        "duplicate meta key #{inspect(hd(duplicate_meta))} for host #{inspect(a.host)}"
      )
    end

    %HostRule{
      kind: a.kind,
      host: a.host,
      query_prefixes: Enum.uniq(a.query_prefixes ++ b.query_prefixes),
      keep: a.keep ++ b.keep,
      operations: merge_query_filters(a.operations ++ b.operations),
      allow_all?: allow_all?,
      deny_all?: deny_all?,
      allow_paths: dedup_regexes(a.allow_paths ++ b.allow_paths),
      deny_paths: dedup_regexes(a.deny_paths ++ b.deny_paths),
      deny_queries: dedup_regexes(a.deny_queries ++ b.deny_queries),
      date_rules: a.date_rules ++ b.date_rules,
      tags: Enum.uniq(a.tags ++ b.tags),
      meta: Map.merge(a.meta, b.meta)
    }
  end

  defp apply_extra_allowed_hosts(ruleset, []), do: ruleset

  defp apply_extra_allowed_hosts(ruleset, extra) do
    hosts_list = resolve_extra_hosts!(extra)

    hosts =
      Enum.reduce(hosts_list, ruleset.hosts, fn raw_host, acc ->
        host = String.downcase(raw_host)

        case Map.get(acc, host) do
          nil ->
            Map.put(acc, host, %HostRule{kind: :host, host: host, allow_all?: true})

          %HostRule{deny_all?: true} ->
            acc

          %HostRule{allow_paths: [_ | _]} ->
            acc

          %HostRule{} = existing ->
            Map.put(acc, host, %{existing | allow_all?: true})
        end
      end)

    %{ruleset | hosts: hosts}
  end

  defp resolve_extra_hosts!({mod, fun, args})
       when is_atom(mod) and is_atom(fun) and is_list(args) do
    apply(mod, fun, args) |> validate_extra_host_list!()
  end

  defp resolve_extra_hosts!(list) when is_list(list), do: validate_extra_host_list!(list)

  defp resolve_extra_hosts!(_other) do
    raise ArgumentError,
          "extra_allowed_hosts expects a list of host strings or an {m, f, a} tuple"
  end

  defp validate_extra_host_list!(list) do
    if Enum.all?(list, &(is_binary(&1) and &1 != "")) do
      list
    else
      raise ArgumentError, "extra_allowed_hosts must contain only non-empty strings"
    end
  end

  # -- Helpers --

  defp merge_query_filters(operations) do
    operations
    |> Enum.chunk_by(fn
      {:drop_query_params_on_path, selector, _prefixes} -> {:query, selector}
      _ -> :other
    end)
    |> Enum.flat_map(fn
      [{:drop_query_params_on_path, selector, _} | _] = filters ->
        prefixes = filters |> Enum.flat_map(&elem(&1, 2)) |> Enum.uniq()
        [{:drop_query_params_on_path, selector, prefixes}]

      other ->
        other
    end)
  end

  defp valid_host?(host) when is_binary(host) do
    host != "" and host == String.downcase(host) and
      not String.contains?(host, @invalid_host_chars)
  end

  defp valid_host?(_host), do: false

  defp valid_wildcard?("*." <> suffix) do
    valid_host?(suffix) and String.contains?(suffix, ".")
  end

  defp valid_wildcard?(_other), do: false

  defp non_empty_string_list!(values, name, meta, file) do
    if is_list(values) and values != [] and Enum.all?(values, &(is_binary(&1) and &1 != "")) do
      values
    else
      error!(file, meta, "#{name} expects a non-empty list of non-empty literal strings")
    end
  end

  defp sigil_regex!({:sigil_r, _, [{:<<>>, _, [source]}, flags]}, name, meta, file)
       when is_binary(source) and is_list(flags) do
    case Regex.compile(source, List.to_string(flags)) do
      {:ok, regex} -> regex
      {:error, reason} -> error!(file, meta, "invalid #{name} regex: #{inspect(reason)}")
    end
  end

  defp sigil_regex!(_other, name, meta, file) do
    error!(file, meta, "#{name} expects a literal ~r regex")
  end

  defp compile_regex!(value, name, meta, file) when is_binary(value) and value != "" do
    case Regex.compile(value) do
      {:ok, regex} -> regex
      {:error, reason} -> error!(file, meta, "invalid #{name} regex: #{inspect(reason)}")
    end
  end

  defp compile_regex!({:sigil_r, _, _} = sigil, name, meta, file) do
    sigil_regex!(sigil, name, meta, file)
  end

  defp compile_regex!(_other, name, meta, file) do
    error!(file, meta, "#{name} expects a literal ~r regex or non-empty regex string")
  end

  defp decode_literal!(val, _meta, _file)
       when is_binary(val) or is_integer(val) or is_float(val) or is_atom(val),
       do: val

  defp decode_literal!({:-, _, [val]}, _meta, _file) when is_integer(val) or is_float(val),
    do: -val

  defp decode_literal!(list, meta, file) when is_list(list),
    do: Enum.map(list, &decode_literal!(&1, meta, file))

  defp decode_literal!({a, b}, meta, file),
    do: {decode_literal!(a, meta, file), decode_literal!(b, meta, file)}

  defp decode_literal!({:{}, _, elems}, meta, file) when is_list(elems),
    do: elems |> Enum.map(&decode_literal!(&1, meta, file)) |> List.to_tuple()

  defp decode_literal!({:%{}, _, pairs}, meta, file) when is_list(pairs) do
    Map.new(pairs, fn {k, v} ->
      {decode_literal!(k, meta, file), decode_literal!(v, meta, file)}
    end)
  end

  defp decode_literal!(_other, meta, file) do
    error!(file, meta, "meta values must be literal Elixir data (no code evaluation)")
  end

  defp dedup_regexes(regexes), do: Enum.uniq_by(regexes, &{&1.source, &1.opts})

  defp validate_date_formats!(formats) when is_map(formats) do
    Enum.each(formats, fn
      {name, {mod, fun}} when is_atom(name) and is_atom(mod) and is_atom(fun) ->
        :ok

      other ->
        raise ArgumentError,
              "date_formats entries must be %{format_atom => {Module, :fun}}, got: #{inspect(other)}"
    end)

    formats
  end

  defp validate_date_formats!(_other) do
    raise ArgumentError, "date_formats must be a map of %{format_atom => {Module, :fun}}"
  end

  defp error!(file, meta, description) do
    raise CompileError, file: file, line: Keyword.get(meta, :line, 1), description: description
  end
end
