defmodule GhostLine.Parser do
  @moduledoc """
  Parses and validates `GhostLine` rule files without evaluating Elixir code.

  Rule files are parsed with `Code.string_to_quoted!/2` and checked strictly
  against the supported literal DSL declarations.
  """

  alias GhostLine.Parser.Date, as: DateParser
  alias GhostLine.Ruleset
  alias GhostLine.Ruleset.{Global, HostRule}
  alias GhostLine.URL

  @date_rule_names [:date_from, :date_from_json]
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

    apply_allow_hosts(ruleset, Keyword.get(opts, :allow_hosts, []))
  end

  @doc """
  Parses a single rule DSL string into a `%GhostLine.Ruleset{}`.
  """
  @spec parse_string!(String.t(), String.t(), keyword()) :: Ruleset.t()
  def parse_string!(source, file \\ "nofile", opts \\ []) when is_binary(source) do
    date_formats = validate_date_formats!(Keyword.get(opts, :date_formats, %{}))

    %Ruleset{files: []}
    |> parse_and_merge!(source, file, date_formats)
    |> apply_allow_hosts(Keyword.get(opts, :allow_hosts, []))
  end

  @doc false
  def sigil_regex!({:sigil_r, _, [{:<<>>, _, [source]}, flags]}, name, meta, file)
      when is_binary(source) and source != "" and is_list(flags) do
    case Regex.compile(source, List.to_string(flags)) do
      {:ok, regex} -> regex
      {:error, reason} -> error!(file, meta, "invalid #{name} regex: #{inspect(reason)}")
    end
  end

  def sigil_regex!(_other, name, meta, file) do
    error!(file, meta, "#{name} expects a non-empty literal ~r regex")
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

  defp parse_group!({:host, meta, [targets, [do: block]]}, file, date_formats) do
    targets = List.wrap(targets)

    if !(targets != [] and Enum.all?(targets, &valid_host_target?/1)) do
      error!(
        file,
        meta,
        "host expects a lowercase literal host, \"*.domain.tld\" wildcard, or non-empty list"
      )
    end

    parsed_rules = Enum.map(expressions(block), &parse_host_rule!(&1, file, date_formats))
    [first | rest] = targets
    {first_kind, first_host} = classify_host_target(first)
    template = build_host_rule(first_kind, first_host, parsed_rules, meta, file)

    [
      {first_kind, meta, template}
      | Enum.map(rest, fn target ->
          {kind, host} = classify_host_target(target)
          {kind, meta, %{template | kind: kind, host: host}}
        end)
    ]
  end

  defp parse_group!({_name, meta, _args}, file, _date_formats) do
    error!(file, meta, "expected a global or host rule group")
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
  defp group_label(:host, %{host: host}), do: "host #{inspect(host)}"
  defp group_label(:host_wildcard, %{host: suffix}), do: "host #{inspect("*." <> suffix)}"

  defp group_key(:global, _item), do: :global
  defp group_key(kind, %{host: host}), do: {kind, host}

  # -- Global rules --

  defp parse_global_rule!({kind, meta, [values]}, file, _df)
       when kind in [:drop_query_params, :drop_query_prefixes] do
    parse_query_rule!(kind, values, meta, file)
  end

  defp parse_global_rule!({:drop_empty_query_params, _meta, []}, _file, _df),
    do: {:query, [:empty]}

  defp parse_global_rule!({:drop_fragment, _meta, []}, _file, _df), do: {:op, :drop_fragment}

  defp parse_global_rule!({:rewrite_path, meta, [regex, replacement]}, file, _df)
       when is_binary(replacement) do
    {:op, {:rewrite_path, sigil_regex!(regex, "rewrite_path", meta, file), replacement}}
  end

  defp parse_global_rule!({:deny_extensions, meta, [values]}, file, _df) do
    strings = non_empty_string_list!(values, "deny_extensions", meta, file)
    {:deny_extensions, Enum.map(strings, &String.downcase/1)}
  end

  defp parse_global_rule!({:deny_substrings, meta, [values]}, file, _df) do
    strings = non_empty_string_list!(values, "deny_substrings", meta, file)
    {:deny_substrings, Enum.map(strings, &String.downcase/1)}
  end

  defp parse_global_rule!({:deny_path, meta, [pattern]}, file, _df) do
    {:deny_path, sigil_regex!(pattern, "deny_path", meta, file)}
  end

  defp parse_global_rule!({:deny_query, meta, [pattern]}, file, _df) do
    {:deny_query, sigil_regex!(pattern, "deny_query", meta, file)}
  end

  defp parse_global_rule!({:max_path_segments, meta, [max]}, file, _df) do
    if is_integer(max) and max > 0 do
      {:max_path_segments, max}
    else
      error!(file, meta, "max_path_segments expects a positive integer")
    end
  end

  defp parse_global_rule!({name, meta, _args}, file, _df) do
    error!(file, meta, "invalid global rule: #{name}")
  end

  defp parse_global_rule!(_expr, file, _df), do: error!(file, [], "expected a global rule")

  defp build_global(rules) do
    Enum.reduce(rules, %Global{}, fn
      {:query, matchers}, acc ->
        %{acc | query_matchers: Enum.uniq(acc.query_matchers ++ matchers)}

      {:op, op}, acc ->
        %{acc | operations: acc.operations ++ [op]}

      {:deny_extensions, exts}, acc ->
        %{acc | deny_extensions: Enum.uniq(acc.deny_extensions ++ exts)}

      {:deny_substrings, subs}, acc ->
        %{acc | deny_substrings: Enum.uniq(acc.deny_substrings ++ subs)}

      {:deny_path, regex}, acc ->
        %{acc | deny_paths: dedup_regexes(acc.deny_paths ++ [regex])}

      {:deny_query, regex}, acc ->
        %{acc | deny_queries: dedup_regexes(acc.deny_queries ++ [regex])}

      {:max_path_segments, max}, acc ->
        %{acc | max_path_segments: max}
    end)
  end

  # -- Host and wildcard rules --

  defp parse_host_rule!({name, _meta, _args} = expr, file, date_formats)
       when name in @date_rule_names do
    {:date, DateParser.parse_rule!(expr, file, date_formats)}
  end

  defp parse_host_rule!({:policy, meta, [policy]}, file, _df) do
    if policy in [:allow, :deny] do
      {:policy, policy, meta}
    else
      error!(file, meta, "policy expects :allow or :deny")
    end
  end

  defp parse_host_rule!({:allow_path, meta, [pattern]}, file, _df) do
    {:allow_path, sigil_regex!(pattern, "allow_path", meta, file)}
  end

  defp parse_host_rule!({:deny_path, meta, [pattern]}, file, _df) do
    {:deny_path, sigil_regex!(pattern, "deny_path", meta, file)}
  end

  defp parse_host_rule!({:deny_query, meta, [pattern]}, file, _df) do
    {:deny_query, sigil_regex!(pattern, "deny_query", meta, file)}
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

  # -- Shared URL cleaning rules --

  defp parse_url_clean_rule!({kind, meta, [values]}, file)
       when kind in [:drop_query_params, :drop_query_prefixes] do
    parse_query_rule!(kind, values, meta, file)
  end

  defp parse_url_clean_rule!({:preserve_query_params, meta, [values]}, file) do
    scoped_query_rule!(:preserve_query_params, values, :all, meta, file)
  end

  defp parse_url_clean_rule!({kind, meta, [values, [path_prefix: "/" <> _ = prefix]]}, file)
       when kind in [:drop_query_params, :drop_query_prefixes, :preserve_query_params] do
    scoped_query_rule!(kind, values, {:prefix, prefix}, meta, file)
  end

  defp parse_url_clean_rule!({kind, meta, [values, [paths: paths]]}, file)
       when kind in [:drop_query_params, :drop_query_prefixes, :preserve_query_params] do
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
  defp parse_url_clean_rule!({:drop_empty_query_params, _meta, []}, _file), do: {:query, [:empty]}

  defp parse_url_clean_rule!({name, meta, _args}, file) do
    error!(file, meta, "invalid rule: #{name}")
  end

  defp parse_url_clean_rule!(_expr, file), do: error!(file, [], "expected a valid rule")

  defp parse_query_rule!(kind, values, meta, file) do
    strings = non_empty_string_list!(values, Atom.to_string(kind), meta, file)

    matchers =
      if kind == :drop_query_params do
        Enum.map(strings, &{:param, &1})
      else
        Enum.map(strings, &{:prefix, &1})
      end

    {:query, matchers}
  end

  defp scoped_query_rule!(kind, values, selector, meta, file) do
    if kind == :preserve_query_params do
      params = non_empty_string_list!(values, "preserve_query_params", meta, file)
      {:preserve, {:preserve_query_params, selector, params}}
    else
      {:query, matchers} = parse_query_rule!(kind, values, meta, file)
      {:op, {:drop_query_params_on_path, selector, matchers}}
    end
  end

  defp build_host_rule(kind, host, rules, _group_meta, file) do
    rule =
      Enum.reduce(rules, %HostRule{kind: kind, host: host}, fn item, acc ->
        apply_host_item!(acc, item, file)
      end)

    %{rule | operations: merge_query_filters(rule.operations)}
  end

  defp apply_host_item!(acc, {:query, matchers}, _file),
    do: %{acc | query_matchers: Enum.uniq(acc.query_matchers ++ matchers)}

  defp apply_host_item!(acc, {:preserve, preserve}, _file),
    do: %{acc | preserve: acc.preserve ++ [preserve]}

  defp apply_host_item!(acc, {:op, op}, _file),
    do: %{acc | operations: acc.operations ++ [op]}

  defp apply_host_item!(acc, {:policy, policy, meta}, file) do
    if acc.policy != nil and acc.policy != policy do
      error!(
        file,
        meta,
        "host #{inspect(display_host(acc))} cannot declare conflicting policies (:allow and :deny)"
      )
    end

    %{acc | policy: policy}
  end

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
      error!(
        file,
        meta,
        "duplicate meta key #{inspect(key)} for host #{inspect(display_host(acc))}"
      )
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

  defp merge_global(a, b) do
    %Global{
      query_matchers: Enum.uniq(a.query_matchers ++ b.query_matchers),
      operations: a.operations ++ b.operations,
      deny_extensions: Enum.uniq(a.deny_extensions ++ b.deny_extensions),
      deny_substrings: Enum.uniq(a.deny_substrings ++ b.deny_substrings),
      deny_paths: dedup_regexes(a.deny_paths ++ b.deny_paths),
      deny_queries: dedup_regexes(a.deny_queries ++ b.deny_queries),
      max_path_segments: b.max_path_segments || a.max_path_segments
    }
  end

  defp merge_host_rules!(a, b, meta, file) do
    policy = merge_policy!(a, b, meta, file)
    duplicate_meta = Map.keys(a.meta) -- (Map.keys(a.meta) -- Map.keys(b.meta))

    if duplicate_meta != [] do
      error!(
        file,
        meta,
        "duplicate meta key #{inspect(hd(duplicate_meta))} for host #{inspect(display_host(a))}"
      )
    end

    %HostRule{
      kind: a.kind,
      host: a.host,
      query_matchers: Enum.uniq(a.query_matchers ++ b.query_matchers),
      preserve: a.preserve ++ b.preserve,
      operations: merge_query_filters(a.operations ++ b.operations),
      policy: policy,
      allow_paths: dedup_regexes(a.allow_paths ++ b.allow_paths),
      deny_paths: dedup_regexes(a.deny_paths ++ b.deny_paths),
      deny_queries: dedup_regexes(a.deny_queries ++ b.deny_queries),
      date_rules: a.date_rules ++ b.date_rules,
      tags: Enum.uniq(a.tags ++ b.tags),
      meta: Map.merge(a.meta, b.meta)
    }
  end

  defp merge_policy!(a, b, meta, file) do
    cond do
      a.policy == nil ->
        b.policy

      b.policy == nil or a.policy == b.policy ->
        a.policy

      true ->
        error!(
          file,
          meta,
          "host #{inspect(display_host(a))} cannot declare conflicting policies (:allow and :deny)"
        )
    end
  end

  defp apply_allow_hosts(ruleset, []), do: ruleset

  defp apply_allow_hosts(ruleset, allow_hosts) do
    raw_targets = resolve_allow_hosts!(allow_hosts)

    {hosts, wildcards} =
      Enum.reduce(raw_targets, {ruleset.hosts, ruleset.wildcards}, fn raw_target,
                                                                      {h_acc, w_acc} ->
        if !is_binary(raw_target), do: invalid_allow_hosts!()

        target = URL.downcase_fast(raw_target)

        case classify_and_validate_target!(target) do
          {:host, host} ->
            {allow_host_in_map(h_acc, :host, host), w_acc}

          {:host_wildcard, suffix} ->
            {h_acc, allow_host_in_map(w_acc, :host_wildcard, suffix)}
        end
      end)

    %{ruleset | hosts: hosts, wildcards: wildcards}
  end

  defp classify_and_validate_target!("*." <> suffix) do
    if valid_host?(suffix) and String.contains?(suffix, ".") do
      {:host_wildcard, suffix}
    else
      invalid_allow_hosts!()
    end
  end

  defp classify_and_validate_target!(host) do
    if valid_host?(host) do
      {:host, host}
    else
      invalid_allow_hosts!()
    end
  end

  defp invalid_allow_hosts! do
    raise ArgumentError,
          "allow_hosts must contain only valid host or \"*.domain.tld\" wildcard strings"
  end

  defp allow_host_in_map(map, kind, host) do
    case Map.get(map, host) do
      nil ->
        Map.put(map, host, %HostRule{kind: kind, host: host, policy: :allow})

      %HostRule{policy: :deny} ->
        map

      %HostRule{allow_paths: [_ | _]} ->
        map

      %HostRule{} = existing ->
        Map.put(map, host, %{existing | policy: :allow})
    end
  end

  defp resolve_allow_hosts!({mod, fun, args})
       when is_atom(mod) and is_atom(fun) and is_list(args) do
    case apply(mod, fun, args) do
      list when is_list(list) -> list
      _other -> raise ArgumentError, "allow_hosts MFA must return a list of host strings"
    end
  end

  defp resolve_allow_hosts!(list) when is_list(list), do: list

  defp resolve_allow_hosts!(_other) do
    raise ArgumentError,
          "allow_hosts expects a list of host strings or an {m, f, a} tuple"
  end

  # -- Helpers --

  defp merge_query_filters(operations) do
    operations
    |> Enum.chunk_by(fn
      {:drop_query_params_on_path, selector, _matchers} -> {:query, selector}
      _ -> :other
    end)
    |> Enum.flat_map(fn
      [{:drop_query_params_on_path, selector, _} | _] = filters ->
        matchers = filters |> Enum.flat_map(&elem(&1, 2)) |> Enum.uniq()
        [{:drop_query_params_on_path, selector, matchers}]

      other ->
        other
    end)
  end

  defp valid_host_target?(target), do: valid_host?(target) or valid_wildcard?(target)

  defp classify_host_target("*." <> suffix), do: {:host_wildcard, suffix}
  defp classify_host_target(host), do: {:host, host}

  defp display_host(%HostRule{kind: :host_wildcard, host: suffix}), do: "*." <> suffix
  defp display_host(%HostRule{host: host}), do: host

  defp valid_host?(<<>>), do: false
  defp valid_host?(host) when is_binary(host), do: scan_valid_host(host)
  defp valid_host?(_host), do: false

  defp scan_valid_host(<<>>), do: true

  defp scan_valid_host(<<c, rest::binary>>)
       when c < 128 and c not in [?\s, ?\t, ?\n, ?\r, ?*, ?/, ?:, ??, ?#] and
              not (c >= ?A and c <= ?Z) do
    scan_valid_host(rest)
  end

  defp scan_valid_host(<<c, _rest::binary>>) when c < 128, do: false

  defp scan_valid_host(rest) do
    rest == String.downcase(rest) and not String.contains?(rest, @invalid_host_chars)
  end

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
