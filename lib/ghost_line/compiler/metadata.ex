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

    tag_index = build_tag_index(exact_tags)
    meta_key_index = build_meta_key_index(exact_meta)
    meta_pair_index = build_meta_pair_index(exact_meta)

    quote do
      unquote(tags_ast(exact_tags, wildcard_tags, tag_index, match_www_tags?))

      unquote(
        meta_ast(exact_meta, wildcard_meta, meta_key_index, meta_pair_index, match_www_meta?)
      )
    end
  end

  defp tags_ast(exact_tags, wildcard_tags, tag_index, match_www?) do
    has_tags? = map_size(exact_tags) > 0 or map_size(wildcard_tags) > 0

    quote do
      unquote(
        map_attrs_ast(
          has_tags?,
          :__gl_tags_exact__,
          exact_tags,
          :__gl_tags_wildcard__,
          wildcard_tags
        )
      )

      @doc """
      Returns the list of compiled tags for a host.
      """
      @spec tags(String.t() | nil) :: [atom()]
      def tags(host) when is_binary(host),
        do:
          unquote(
            lookup_body_ast(has_tags?, :__gl_tags_exact__, :__gl_tags_wildcard__, match_www?, [])
          )

      def tags(_host), do: []

      @doc """
      Returns `true` when the host carries `tag`.
      """
      @spec tagged?(String.t() | nil, atom()) :: boolean()
      def tagged?(host, tag) when is_binary(host) and is_atom(tag), do: tag in tags(host)
      def tagged?(_host, _tag), do: false

      unquote(hosts_with_tag_ast(tag_index))
    end
  end

  defp meta_ast(exact_meta, wildcard_meta, meta_key_index, meta_pair_index, match_www?) do
    has_meta? = map_size(exact_meta) > 0 or map_size(wildcard_meta) > 0

    quote do
      unquote(
        map_attrs_ast(
          has_meta?,
          :__gl_meta_exact__,
          exact_meta,
          :__gl_meta_wildcard__,
          wildcard_meta
        )
      )

      @doc """
      Returns the full compiled metadata map for a host.
      """
      @spec meta(String.t() | nil) :: map()
      def meta(host) when is_binary(host),
        do:
          unquote(
            lookup_body_ast(has_meta?, :__gl_meta_exact__, :__gl_meta_wildcard__, match_www?, %{})
          )

      def meta(_host), do: %{}

      @doc """
      Returns the compiled metadata value for `key` on `host`, or `default`.
      """
      @spec meta(String.t() | nil, atom(), term()) :: term()
      def meta(host, key, default \\ nil)
      unquote(meta_key_clauses_ast(has_meta?))

      unquote(hosts_with_meta_ast(meta_key_index, meta_pair_index))
    end
  end

  defp hosts_with_tag_ast(tag_index) when map_size(tag_index) == 0 do
    quote do
      @doc """
      Returns all compiled exact hosts that carry `tag`.
      """
      @spec hosts_with_tag(atom()) :: [String.t()]
      def hosts_with_tag(tag) when is_atom(tag), do: []
    end
  end

  defp hosts_with_tag_ast(tag_index) do
    quote do
      @__gl_tag_index__ unquote(Macro.escape(tag_index))

      @doc """
      Returns all compiled exact hosts that carry `tag`.
      """
      @spec hosts_with_tag(atom()) :: [String.t()]
      def hosts_with_tag(tag) when is_atom(tag), do: Map.get(@__gl_tag_index__, tag, [])
    end
  end

  defp hosts_with_meta_ast(meta_key_index, _meta_pair_index)
       when map_size(meta_key_index) == 0 do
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

  defp hosts_with_meta_ast(meta_key_index, meta_pair_index) do
    quote do
      @__gl_meta_key_index__ unquote(Macro.escape(meta_key_index))
      @__gl_meta_pair_index__ unquote(Macro.escape(meta_pair_index))

      @doc """
      Returns all compiled exact hosts that define metadata `key`.
      """
      @spec hosts_with_meta(atom()) :: [String.t()]
      def hosts_with_meta(key) when is_atom(key), do: Map.get(@__gl_meta_key_index__, key, [])

      @doc """
      Returns all compiled exact hosts where metadata `key` equals `value`.
      """
      @spec hosts_with_meta(atom(), term()) :: [String.t()]
      def hosts_with_meta(key, value) when is_atom(key),
        do: Map.get(@__gl_meta_pair_index__, {key, value}, [])
    end
  end

  defp map_attrs_ast(false, _e_attr, _exact, _w_attr, _wildcard), do: quote(do: nil)

  defp map_attrs_ast(true, exact_attr, exact, wildcard_attr, wildcard) do
    quote do
      Module.put_attribute(__MODULE__, unquote(exact_attr), unquote(Macro.escape(exact)))
      Module.put_attribute(__MODULE__, unquote(wildcard_attr), unquote(Macro.escape(wildcard)))
    end
  end

  defp lookup_body_ast(false, _exact_attr, _wildcard_attr, _match_www?, empty) do
    quote do
      _ = host
      unquote(Macro.escape(empty))
    end
  end

  defp lookup_body_ast(true, exact_attr, wildcard_attr, match_www?, empty) do
    exact_ref = {:@, [], [{exact_attr, [], nil}]}
    wildcard_ref = {:@, [], [{wildcard_attr, [], nil}]}

    quote do
      case Lookup.fetch(
             unquote(exact_ref),
             unquote(wildcard_ref),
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

  defp build_tag_index(exact_tags) do
    exact_tags
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.flat_map(fn {host, tags} -> Enum.map(tags, &{&1, host}) end)
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
  end

  defp build_meta_key_index(exact_meta) do
    exact_meta
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.flat_map(fn {host, meta} -> Enum.map(Map.keys(meta), &{&1, host}) end)
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
  end

  defp build_meta_pair_index(exact_meta) do
    exact_meta
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.flat_map(fn {host, meta} -> Enum.map(meta, fn {k, v} -> {{k, v}, host} end) end)
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
  end
end
