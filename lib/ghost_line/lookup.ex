defmodule GhostLine.Lookup do
  @moduledoc false

  alias GhostLine.URL

  @doc false
  @spec fetch(map(), map(), String.t(), boolean()) :: {:ok, term()} | :error
  def fetch(exact_map, wildcard_map, host, match_www?) when is_binary(host) do
    case fetch_exact(exact_map, host, match_www?) do
      {:ok, _} = found -> found
      :error -> fetch_wildcard(wildcard_map, host)
    end
  end

  @doc false
  @spec find_value(map(), map(), String.t(), boolean(), (term() -> term())) :: term()
  def find_value(exact_map, wildcard_map, host, match_www?, fun) when is_binary(host) do
    find_exact(exact_map, host, match_www?, fun) ||
      find_wildcard(wildcard_map, host, fun)
  end

  defp fetch_exact(exact_map, _host, _match_www?) when map_size(exact_map) == 0, do: :error

  defp fetch_exact(exact_map, host, false) do
    Map.fetch(exact_map, host)
  end

  defp fetch_exact(exact_map, host, true) do
    case Map.fetch(exact_map, host) do
      {:ok, _} = found -> found
      :error -> Map.fetch(exact_map, URL.www_variant(host))
    end
  end

  defp fetch_wildcard(wildcard_map, _host) when map_size(wildcard_map) == 0, do: :error

  defp fetch_wildcard(wildcard_map, host) do
    fetch_wildcard_suffixes(URL.wildcard_suffixes(host), wildcard_map)
  end

  defp fetch_wildcard_suffixes([], _wildcard_map), do: :error

  defp fetch_wildcard_suffixes([suffix | rest], wildcard_map) do
    case Map.fetch(wildcard_map, suffix) do
      {:ok, _} = found -> found
      :error -> fetch_wildcard_suffixes(rest, wildcard_map)
    end
  end

  defp find_exact(exact_map, _host, _match_www?, _fun) when map_size(exact_map) == 0, do: nil

  defp find_exact(exact_map, host, false, fun) do
    case Map.fetch(exact_map, host) do
      {:ok, entry} -> fun.(entry)
      :error -> nil
    end
  end

  defp find_exact(exact_map, host, true, fun) do
    first =
      case Map.fetch(exact_map, host) do
        {:ok, entry} -> fun.(entry)
        :error -> nil
      end

    first ||
      case Map.fetch(exact_map, URL.www_variant(host)) do
        {:ok, entry} -> fun.(entry)
        :error -> nil
      end
  end

  defp find_wildcard(wildcard_map, _host, _fun) when map_size(wildcard_map) == 0, do: nil

  defp find_wildcard(wildcard_map, host, fun) do
    find_wildcard_suffixes(URL.wildcard_suffixes(host), wildcard_map, fun)
  end

  defp find_wildcard_suffixes([], _wildcard_map, _fun), do: nil

  defp find_wildcard_suffixes([suffix | rest], wildcard_map, fun) do
    result =
      case Map.fetch(wildcard_map, suffix) do
        {:ok, entry} -> fun.(entry)
        :error -> nil
      end

    result || find_wildcard_suffixes(rest, wildcard_map, fun)
  end
end
