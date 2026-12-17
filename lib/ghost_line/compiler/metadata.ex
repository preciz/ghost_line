defmodule GhostLine.Compiler.Metadata do
  @moduledoc false

  alias GhostLine.Lookup
  alias GhostLine.Ruleset
  alias GhostLine.URL

  @doc false
  def generate(%Ruleset{} = ruleset, opts) do
    match_www_tags? = Keyword.fetch!(opts, :match_www_tags?)
    match_www_meta? = Keyword.fetch!(opts, :match_www_meta?)

    exact_tags = build_map(ruleset.hosts, & &1.tags, &(&1 != []))
    wildcard_tags = build_map(ruleset.wildcards, & &1.tags, &(&1 != []))
    exact_meta = build_map(ruleset.hosts, & &1.meta, &(&1 != %{}))
    wildcard_meta = build_map(ruleset.wildcards, & &1.meta, &(&1 != %{}))

    runtime_data =
      %{}
      |> maybe_put_map(:tags_exact, exact_tags)
      |> maybe_put_map(:tags_wildcard, wildcard_tags)
      |> maybe_put_map(:meta_exact, exact_meta)
      |> maybe_put_map(:meta_wildcard, wildcard_meta)

    has_tags? = map_size(exact_tags) > 0 or map_size(wildcard_tags) > 0
    has_meta? = map_size(exact_meta) > 0 or map_size(wildcard_meta) > 0

    ast =
      quote do
        unquote(tags_ast(has_tags?, map_size(exact_tags) > 0, match_www_tags?))
        unquote(meta_ast(has_meta?, map_size(exact_meta) > 0, match_www_meta?))
      end

    {runtime_data, ast}
  end

  defp maybe_put_map(acc, _key, map) when map_size(map) == 0, do: acc
  defp maybe_put_map(acc, key, map), do: Map.put(acc, key, map)

  defp tags_ast(has_tags?, has_tag_index?, match_www?) do
    quote do
      @doc """
      Returns the list of compiled tags for a host.
      """
      @spec tags(String.t() | nil) :: [atom()]
      def tags(host) when is_binary(host),
        do: unquote(lookup_body_ast(has_tags?, :tags_exact, :tags_wildcard, match_www?, []))

      def tags(_host), do: []

      @doc """
      Returns `true` when the host carries `tag`.
      """
      @spec tagged?(String.t() | nil, atom()) :: boolean()
      def tagged?(host, tag) when is_binary(host) and is_atom(tag), do: tag in tags(host)
      def tagged?(_host, _tag), do: false

      unquote(hosts_with_tag_ast(has_tag_index?))
    end
  end

  defp meta_ast(has_meta?, has_meta_index?, match_www?) do
    quote do
      @doc """
      Returns the full compiled metadata map for a host.
      """
      @spec meta(String.t() | nil) :: map()
      def meta(host) when is_binary(host),
        do: unquote(lookup_body_ast(has_meta?, :meta_exact, :meta_wildcard, match_www?, %{}))

      def meta(_host), do: %{}

      @doc """
      Returns the compiled metadata value for `key` on `host`, or `default`.
      """
      @spec meta(String.t() | nil, atom(), term()) :: term()
      def meta(host, key, default \\ nil)
      unquote(meta_key_clauses_ast(has_meta?))

      unquote(hosts_with_meta_ast(has_meta_index?))
    end
  end

  defp hosts_with_tag_ast(false) do
    quote do
      @doc """
      Returns all compiled exact hosts that carry `tag`.
      """
      @spec hosts_with_tag(atom()) :: [String.t()]
      def hosts_with_tag(tag) when is_atom(tag), do: []
    end
  end

  defp hosts_with_tag_ast(true) do
    quote do
      @doc """
      Returns all compiled exact hosts that carry `tag`.
      """
      @spec hosts_with_tag(atom()) :: [String.t()]
      def hosts_with_tag(tag) when is_atom(tag), do: Map.get(__gl_runtime__().tag_index, tag, [])
    end
  end

  defp hosts_with_meta_ast(false) do
    quote do
      @doc """
      Returns all compiled exact hosts that define metadata `key`.
      """
      @spec hosts_with_meta(atom()) :: [String.t()]
      def hosts_with_meta(key) when is_atom(key), do: []

      @doc """
      Returns all compiled exact hosts where metadata `key` equals `value`.
      """
      @spec hosts_with_meta(atom(), term()) :: [String.t()]
      def hosts_with_meta(key, _value) when is_atom(key), do: []
    end
  end

  defp hosts_with_meta_ast(true) do
    quote do
      @doc """
      Returns all compiled exact hosts that define metadata `key`.
      """
      @spec hosts_with_meta(atom()) :: [String.t()]
      def hosts_with_meta(key) when is_atom(key),
        do: Map.get(__gl_runtime__().meta_key_index, key, [])

      @doc """
      Returns all compiled exact hosts where metadata `key` equals `value`.
      """
      @spec hosts_with_meta(atom(), term()) :: [String.t()]
      def hosts_with_meta(key, value) when is_atom(key),
        do: Map.get(__gl_runtime__().meta_pair_index, {key, value}, [])
    end
  end

  defp lookup_body_ast(false, _exact_field, _wildcard_field, _match_www?, empty) do
    quote do
      _ = host
      unquote(Macro.escape(empty))
    end
  end

  defp lookup_body_ast(true, exact_field, wildcard_field, match_www?, empty) do
    exact_access = {{:., [], [{:rt, [], __MODULE__}, exact_field]}, [no_parens: true], []}
    wildcard_access = {{:., [], [{:rt, [], __MODULE__}, wildcard_field]}, [no_parens: true], []}

    quote do
      rt = __gl_runtime__()

      case Lookup.fetch(
             unquote(exact_access),
             unquote(wildcard_access),
             URL.normalize_host(host),
             unquote(match_www?)
           ) do
        {:ok, value} -> value
        :error -> unquote(Macro.escape(empty))
      end
    end
  end

  defp meta_key_clauses_ast(true) do
    quote do
      def meta(host, key, default) when is_binary(host) and is_atom(key),
        do: Map.get(meta(host), key, default)

      def meta(_host, _key, default), do: default
    end
  end

  defp meta_key_clauses_ast(false) do
    quote do
      def meta(_host, _key, default), do: default
    end
  end

  defp build_map(host_rules, extractor, keep?) do
    for {host, rule} <- host_rules,
        val = extractor.(rule),
        keep?.(val),
        into: %{},
        do: {host, val}
  end
end
