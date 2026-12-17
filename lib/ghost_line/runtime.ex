defmodule GhostLine.Runtime do
  @moduledoc false

  @type t :: %__MODULE__{
          regexes: tuple(),
          deny_cp: :binary.cp() | nil,
          guard_exact: map(),
          guard_wildcard: map(),
          regex_sources: tuple(),
          allowed_hosts: [String.t()],
          wildcard_hosts: [String.t()],
          tags_exact: map(),
          tags_wildcard: map(),
          tag_index: map(),
          meta_exact: map(),
          meta_wildcard: map(),
          meta_key_index: map(),
          meta_pair_index: map(),
          query_exact: map(),
          query_wildcard: map(),
          path_exact: map(),
          path_wildcard: map(),
          date_exact: map(),
          date_wildcard: map()
        }

  defstruct regexes: {},
            deny_cp: nil,
            guard_exact: %{},
            guard_wildcard: %{},
            regex_sources: {},
            allowed_hosts: [],
            wildcard_hosts: [],
            tags_exact: %{},
            tags_wildcard: %{},
            tag_index: %{},
            meta_exact: %{},
            meta_wildcard: %{},
            meta_key_index: %{},
            meta_pair_index: %{},
            query_exact: %{},
            query_wildcard: %{},
            path_exact: %{},
            path_wildcard: %{},
            date_exact: %{},
            date_wildcard: %{}

  @doc false
  @spec encode(map()) :: {binary(), binary()}
  def encode(static_data) when is_map(static_data) do
    payload = :erlang.term_to_binary(static_data, [:compressed])
    version = :erlang.md5(payload)
    {version, payload}
  end

  @doc false
  @spec ensure_loaded(module(), binary(), binary()) :: :ok
  def ensure_loaded(module, version, payload) do
    case :persistent_term.get({module, :ghost_line_runtime}, nil) do
      {^version, _runtime} ->
        :ok

      _ ->
        _ = load(module, version, payload)
        :ok
    end
  end

  @doc false
  @spec load(module(), binary(), binary()) :: t()
  def load(module, version, payload) do
    static = :erlang.binary_to_term(payload)
    {regex_specs, static} = Map.pop(static, :regex_specs, [])
    {deny_substrings, static} = Map.pop(static, :deny_substrings, [])

    guard_exact = Map.get(static, :guard_exact, %{})
    guard_wildcard = Map.get(static, :guard_wildcard, %{})
    tags_exact = Map.get(static, :tags_exact, %{})
    meta_exact = Map.get(static, :meta_exact, %{})

    regexes =
      regex_specs
      |> Enum.map(fn {source, opts} -> Regex.compile!(source, opts) end)
      |> List.to_tuple()

    deny_cp =
      case deny_substrings do
        [] -> nil
        patterns -> :binary.compile_pattern(patterns)
      end

    derived = %{
      regexes: regexes,
      deny_cp: deny_cp,
      allowed_hosts: derive_allowed_hosts(guard_exact),
      wildcard_hosts: derive_wildcard_hosts(guard_wildcard),
      tag_index: derive_tag_index(tags_exact),
      meta_key_index: derive_meta_key_index(meta_exact),
      meta_pair_index: derive_meta_pair_index(meta_exact)
    }

    runtime = struct!(__MODULE__, Map.merge(static, derived))
    :persistent_term.put({module, :ghost_line_runtime}, {version, runtime})
    runtime
  end

  defp derive_allowed_hosts(guard_exact) when map_size(guard_exact) == 0, do: []

  defp derive_allowed_hosts(guard_exact) do
    for({host, entry} <- guard_exact, entry_allowed?(entry), do: host)
    |> Enum.sort()
  end

  defp derive_wildcard_hosts(guard_wildcard) when map_size(guard_wildcard) == 0, do: []

  defp derive_wildcard_hosts(guard_wildcard) do
    for({suffix, entry} <- guard_wildcard, entry_allowed?(entry), do: "*." <> suffix)
    |> Enum.sort()
  end

  defp entry_allowed?(:allow), do: true
  defp entry_allowed?({:allow, _, _}), do: true
  defp entry_allowed?({:scoped, _, _, _}), do: true
  defp entry_allowed?(_other), do: false

  defp derive_tag_index(tags_exact) when map_size(tags_exact) == 0, do: %{}

  defp derive_tag_index(tags_exact) do
    tags_exact
    |> Enum.reduce(%{}, fn {host, tags}, acc ->
      Enum.reduce(tags, acc, fn tag, inner ->
        Map.update(inner, tag, [host], &[host | &1])
      end)
    end)
    |> Map.new(fn {tag, hosts} -> {tag, Enum.sort(hosts)} end)
  end

  defp derive_meta_key_index(meta_exact) when map_size(meta_exact) == 0, do: %{}

  defp derive_meta_key_index(meta_exact) do
    meta_exact
    |> Enum.reduce(%{}, fn {host, meta}, acc ->
      Enum.reduce(Map.keys(meta), acc, fn key, inner ->
        Map.update(inner, key, [host], &[host | &1])
      end)
    end)
    |> Map.new(fn {key, hosts} -> {key, Enum.sort(hosts)} end)
  end

  defp derive_meta_pair_index(meta_exact) when map_size(meta_exact) == 0, do: %{}

  defp derive_meta_pair_index(meta_exact) do
    meta_exact
    |> Enum.reduce(%{}, fn {host, meta}, acc ->
      Enum.reduce(meta, acc, fn pair, inner ->
        Map.update(inner, pair, [host], &[host | &1])
      end)
    end)
    |> Map.new(fn {pair, hosts} -> {pair, Enum.sort(hosts)} end)
  end
end
