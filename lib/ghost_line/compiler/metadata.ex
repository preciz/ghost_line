defmodule GhostLine.Compiler.Metadata do
  @moduledoc false

  alias GhostLine.Ruleset
  alias GhostLine.URL

  @doc false
  def generate(%Ruleset{} = ruleset, opts) do
    match_www_tags? = Keyword.fetch!(opts, :match_www_tags?)
    match_www_meta? = Keyword.fetch!(opts, :match_www_meta?)

    exact_tags =
      ruleset.hosts
      |> Map.values()
      |> Enum.filter(&(&1.tags != []))
      |> Enum.sort_by(& &1.host)

    wildcard_tags =
      ruleset.wildcards
      |> Map.values()
      |> Enum.filter(&(&1.tags != []))
      |> Enum.sort_by(& &1.host)

    exact_meta =
      ruleset.hosts
      |> Map.values()
      |> Enum.filter(&(&1.meta != %{}))
      |> Enum.sort_by(& &1.host)

    wildcard_meta =
      ruleset.wildcards
      |> Map.values()
      |> Enum.filter(&(&1.meta != %{}))
      |> Enum.sort_by(& &1.host)

    tag_index = build_tag_index(exact_tags)
    meta_key_index = build_meta_key_index(exact_meta)
    meta_pair_index = build_meta_pair_index(exact_meta)

    has_tags? = exact_tags != [] or wildcard_tags != []
    has_meta? = exact_meta != [] or wildcard_meta != []

    quote do
      unquote(tags_api_ast(tag_index, has_tags?))
      unquote(meta_api_ast(meta_key_index, meta_pair_index, has_meta?))

      unquote(
        lookup_chain(
          :__gl_tags_lookup__,
          :__gl_tags_exact__,
          :__gl_tags_wildcard__,
          exact_tags,
          wildcard_tags,
          & &1.tags,
          match_www_tags?
        )
      )

      unquote(
        lookup_chain(
          :__gl_meta_lookup__,
          :__gl_meta_exact__,
          :__gl_meta_wildcard__,
          exact_meta,
          wildcard_meta,
          & &1.meta,
          match_www_meta?
        )
      )
    end
  end

  defp tags_api_ast(tag_index, has_tags?) do
    tags_body =
      if has_tags? do
        quote do
          case __gl_tags_lookup__(URL.normalize_host(host)) do
            {:ok, list} -> list
            :none -> []
          end
        end
      else
        quote do
          _ = host
          []
        end
      end

    quote do
      @doc """
      Returns the list of compiled tags for a host.
      """
      @spec tags(String.t() | nil) :: [atom()]
      def tags(host) when is_binary(host), do: unquote(tags_body)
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

  defp hosts_with_tag_ast(tag_index) do
    index_clauses =
      Enum.map(tag_index, fn {tag, hosts} ->
        quote(do: def(hosts_with_tag(unquote(tag)), do: unquote(hosts)))
      end)

    quote do
      @doc """
      Returns all compiled exact hosts that carry `tag`.
      """
      @spec hosts_with_tag(atom()) :: [String.t()]
      unquote_splicing(index_clauses)
      def hosts_with_tag(tag) when is_atom(tag), do: []
    end
  end

  defp meta_api_ast(meta_key_index, meta_pair_index, has_meta?) do
    meta_body = meta_lookup_body(has_meta?)
    meta_key_clauses = meta_key_clauses_ast(has_meta?)

    quote do
      @doc """
      Returns the full compiled metadata map for a host.
      """
      @spec meta(String.t() | nil) :: map()
      def meta(host) when is_binary(host), do: unquote(meta_body)
      def meta(_host), do: %{}

      @doc """
      Returns the compiled metadata value for `key` on `host`, or `default`.
      """
      @spec meta(String.t() | nil, atom(), term()) :: term()
      def meta(host, key, default \\ nil)
      unquote(meta_key_clauses)

      unquote(hosts_with_meta_ast(meta_key_index, meta_pair_index))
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

  defp meta_lookup_body(true) do
    quote do
      case __gl_meta_lookup__(URL.normalize_host(host)) do
        {:ok, map} -> map
        :none -> %{}
      end
    end
  end

  defp meta_lookup_body(false) do
    quote do
      _ = host
      %{}
    end
  end

  defp hosts_with_meta_ast(meta_key_index, meta_pair_index) do
    key_clauses =
      Enum.map(meta_key_index, fn {key, hosts} ->
        quote(do: def(hosts_with_meta(unquote(key)), do: unquote(hosts)))
      end)

    pair_clauses =
      Enum.map(meta_pair_index, fn {{key, value}, hosts} ->
        quote(
          do: def(hosts_with_meta(unquote(key), unquote(Macro.escape(value))), do: unquote(hosts))
        )
      end)

    quote do
      @doc """
      Returns all compiled exact hosts that define metadata `key`.
      """
      @spec hosts_with_meta(atom()) :: [String.t()]
      unquote_splicing(key_clauses)
      def hosts_with_meta(key) when is_atom(key), do: []

      @doc """
      Returns all compiled exact hosts where metadata `key` equals `value`.
      """
      @spec hosts_with_meta(atom(), term()) :: [String.t()]
      unquote_splicing(pair_clauses)
      def hosts_with_meta(key, _value) when is_atom(key), do: []
    end
  end

  defp lookup_chain(_lookup_fn, _exact_fn, _wildcard_fn, [], [], _extractor, _match_www?),
    do: quote(do: nil)

  defp lookup_chain(lookup_fn, _exact_fn, wildcard_fn, [], wildcards, extractor, _match_www?) do
    wildcard_loop = String.to_atom("#{wildcard_fn}_loop")
    wildcard_clauses = value_clauses(wildcard_fn, wildcards, extractor)

    quote do
      defp unquote(lookup_fn)(host), do: unquote(wildcard_loop)(URL.wildcard_suffixes(host))
      unquote(chain_wildcard_loop_ast(wildcard_loop, wildcard_fn))
      unquote_splicing(wildcard_clauses)
      defp unquote(wildcard_fn)(_suffix), do: :none
    end
  end

  defp lookup_chain(lookup_fn, exact_fn, _wildcard_fn, exact, [], extractor, match_www?) do
    exact_clauses = value_clauses(exact_fn, exact, extractor)

    quote do
      unquote(chain_entry_ast(lookup_fn, exact_fn, chain_www_step(exact_fn, :none, match_www?)))
      unquote_splicing(exact_clauses)
      defp unquote(exact_fn)(_host), do: :none
    end
  end

  defp lookup_chain(lookup_fn, exact_fn, wildcard_fn, exact, wildcards, extractor, match_www?) do
    wildcard_loop = String.to_atom("#{wildcard_fn}_loop")
    exact_clauses = value_clauses(exact_fn, exact, extractor)
    wildcard_clauses = value_clauses(wildcard_fn, wildcards, extractor)
    fallback = quote(do: unquote(wildcard_loop)(URL.wildcard_suffixes(host)))

    quote do
      unquote(
        chain_entry_ast(lookup_fn, exact_fn, chain_www_step(exact_fn, fallback, match_www?))
      )

      unquote(chain_wildcard_loop_ast(wildcard_loop, wildcard_fn))
      unquote_splicing(exact_clauses)
      defp unquote(exact_fn)(_host), do: :none
      unquote_splicing(wildcard_clauses)
      defp unquote(wildcard_fn)(_suffix), do: :none
    end
  end

  defp value_clauses(fn_name, rules, extractor) do
    Enum.map(rules, fn rule ->
      quote do
        defp unquote(fn_name)(unquote(rule.host)),
          do: {:ok, unquote(Macro.escape(extractor.(rule)))}
      end
    end)
  end

  defp chain_www_step(exact_fn, fallback, true) do
    quote do
      case unquote(exact_fn)(URL.www_variant(host)) do
        {:ok, val} -> {:ok, val}
        :none -> unquote(fallback)
      end
    end
  end

  defp chain_www_step(_exact_fn, fallback, false), do: fallback

  defp chain_entry_ast(lookup_fn, exact_fn, www_step) do
    quote do
      defp unquote(lookup_fn)(host) do
        case unquote(exact_fn)(host) do
          {:ok, val} -> {:ok, val}
          :none -> unquote(www_step)
        end
      end
    end
  end

  defp chain_wildcard_loop_ast(wildcard_loop, wildcard_fn) do
    quote do
      defp unquote(wildcard_loop)([]), do: :none

      defp unquote(wildcard_loop)([suffix | rest]) do
        case unquote(wildcard_fn)(suffix) do
          {:ok, val} -> {:ok, val}
          :none -> unquote(wildcard_loop)(rest)
        end
      end
    end
  end

  defp build_tag_index(exact_tags) do
    exact_tags
    |> Enum.flat_map(fn rule -> Enum.map(rule.tags, &{&1, rule.host}) end)
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
    |> Enum.sort_by(&elem(&1, 0))
  end

  defp build_meta_key_index(exact_meta) do
    exact_meta
    |> Enum.flat_map(fn rule -> Enum.map(Map.keys(rule.meta), &{&1, rule.host}) end)
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
    |> Enum.sort_by(&elem(&1, 0))
  end

  defp build_meta_pair_index(exact_meta) do
    exact_meta
    |> Enum.flat_map(fn rule -> Enum.map(rule.meta, fn {k, v} -> {{k, v}, rule.host} end) end)
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
    |> Enum.sort_by(&elem(&1, 0))
  end
end
