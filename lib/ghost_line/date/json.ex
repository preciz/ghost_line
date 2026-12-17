if Code.ensure_loaded?(Floki) do
  defmodule GhostLine.Date.JSON do
    @moduledoc """
    Reads dates from JSON objects selected by an explicit key path and optional filters.

    String path segments select object keys. `:*` selects the immediate values of
    an object or array. Paths never search descendants implicitly.
    """

    alias GhostLine.Date, as: DateHelpers

    @doc false
    def date(
          html_tree,
          path,
          %{id_field: id_field} = rule,
          path_pattern,
          min_year,
          allow_future?
        )
        when is_binary(id_field) and is_binary(path) do
      case Regex.run(path_pattern, path, capture: ["id"]) do
        [id] when id != "" ->
          id = if rule.id_prefix, do: rule.id_prefix <> id, else: id
          extract_date(html_tree, rule, [{id_field, id} | rule.match], min_year, allow_future?)

        _ ->
          nil
      end
    end

    def date(html_tree, _path, %{id_field: nil} = rule, _path_pattern, min_year, allow_future?) do
      extract_date(html_tree, rule, rule.match, min_year, allow_future?)
    end

    def date(_html_tree, _path, _rule, _path_pattern, _min_year, _allow_future?), do: nil

    defp extract_date(html_tree, rule, match_fields, min_year, allow_future?) do
      html_tree
      |> Floki.find(rule.selectors)
      |> Enum.flat_map(&matching_objects(&1, rule.object_path, match_fields))
      |> pick_date(rule.date_fields, rule.format, min_year, allow_future?)
    end

    defp matching_objects(element, path, match_fields) do
      case JSON.decode(Floki.text(element, js: true)) do
        {:ok, value} -> at_path(value, path, match_fields)
        {:error, _} -> []
      end
    end

    defp at_path(value, [], match_fields) when is_map(value) do
      if matches_fields?(value, match_fields), do: [value], else: []
    end

    defp at_path(value, [:* | rest], match_fields) when is_map(value),
      do: value |> Map.values() |> Enum.flat_map(&at_path(&1, rest, match_fields))

    defp at_path(value, [:* | rest], match_fields) when is_list(value),
      do: Enum.flat_map(value, &at_path(&1, rest, match_fields))

    defp at_path(value, [key | rest], match_fields) when is_map(value),
      do: at_path(Map.get(value, key), rest, match_fields)

    defp at_path(_value, _path, _match_fields), do: []

    defp matches_fields?(_object, []), do: true

    defp matches_fields?(object, [{key, value} | rest]) do
      Map.get(object, key) == value and matches_fields?(object, rest)
    end

    defp pick_date([], _fields, _format, _min_year, _allow_future?), do: nil

    defp pick_date([object], [field | rest], format, min_year, allow_future?) do
      case Map.get(object, field) do
        nil -> pick_date([object], rest, format, min_year, allow_future?)
        value -> parse_value(value, format, min_year, allow_future?)
      end
    end

    defp pick_date(objects, [field | rest], format, min_year, allow_future?) do
      values = Enum.map(objects, &Map.get(&1, field))

      if Enum.all?(values, &is_nil/1) do
        pick_date(objects, rest, format, min_year, allow_future?)
      else
        DateHelpers.unique_date(values, format, min_year, allow_future?)
      end
    end

    defp pick_date(_objects, [], _format, _min_year, _allow_future?), do: nil

    defp parse_value(value, :iso8601, min_year, allow_future?),
      do: DateHelpers.parse_iso_date(value, min_year, allow_future?)

    defp parse_value(value, format, min_year, allow_future?),
      do: DateHelpers.parse(value, format, min_year, allow_future?)
  end
end
