if Code.ensure_loaded?(Floki) do
  defmodule GhostLine.Date.ScriptList do
    @moduledoc """
    Reads ISO dates from `list.push({key: 'value', ...})` script data.

    Only flat objects with literal string values are read. Scripts are never
    evaluated. Duplicate IDs must agree on one valid date.
    """

    alias Floki.Selector.Parser
    alias GhostLine.Date, as: DateHelpers

    @scripts Parser.parse("script")
    # Consume ordinary string contents in runs without backtracking.
    @string ~S/(?:'(?:[^'\\]++|\\.)*+'|"(?:[^"\\]++|\\.)*+")/
    @identifier "[A-Za-z_$][A-Za-z0-9_$]*"
    @field "#{@identifier}\\s*+:\\s*+#{@string}\\s*+"
    @property Regex.compile!("(#{@identifier})\\s*+:\\s*+(#{@string})", "s")

    @doc false
    def entry_pattern(list) do
      Regex.compile!(
        "(?<![\\w.$])#{Regex.escape(list)}\\s*+\\.\\s*+push\\s*+\\(\\s*+\\{\\s*+" <>
          "(#{@field}(?:,\\s*+#{@field})*+,?)\\s*+\\}\\s*+\\)",
        "s"
      )
    end

    @doc false
    def date(html_tree, path, rule, entry_pattern, path_pattern, min_year)
        when is_binary(path) do
      case Regex.run(path_pattern, path, capture: ["id"]) do
        [id] when id != "" ->
          html_tree
          |> matching_dates(id, rule, entry_pattern)
          |> DateHelpers.unique_iso_date(min_year)

        _ ->
          nil
      end
    end

    def date(_html_tree, _path, _rule, _entry_pattern, _path_pattern, _min_year), do: nil

    defp matching_dates(html_tree, id, rule, entry_pattern) do
      html_tree
      |> matching_objects(id, entry_pattern)
      |> Enum.flat_map(fn object ->
        properties =
          for [key, quoted] <- Regex.scan(@property, object, capture: :all_but_first),
              key == rule.id_field or key == rule.date_field,
              do: {key, binary_part(quoted, 1, byte_size(quoted) - 2)}

        ids = values(properties, rule.id_field)

        cond do
          ids == [id] -> [single_value(values(properties, rule.date_field))]
          id in ids -> [nil]
          true -> []
        end
      end)
    end

    defp matching_objects(html_tree, id, pattern) do
      # Capture offsets so unrelated script bodies are not copied into binaries.
      for script <- Floki.find(html_tree, @scripts),
          text = Floki.text(script, js: true),
          String.contains?(text, id),
          [{start, length}] <- Regex.scan(pattern, text, capture: :all_but_first, return: :index),
          object = binary_part(text, start, length),
          String.contains?(object, id),
          do: object
    end

    defp values(properties, key) do
      for {^key, value} <- properties, do: value
    end

    defp single_value([value]), do: value
    defp single_value(_values), do: nil
  end
end
