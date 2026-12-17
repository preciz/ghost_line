defmodule GhostLine.Parser.Date do
  @moduledoc false

  alias Floki.Selector.Parser, as: SelectorParser
  alias GhostLine.Date, as: DateHelpers
  alias GhostLine.Date.ScriptList

  @identifier_regex ~r/\A[A-Za-z_$][A-Za-z0-9_$]*\z/

  def parse_rule!({:date_from, meta, [selector, opts]}, file, date_formats)
      when is_binary(selector) and is_list(opts) do
    ensure_floki!(file, meta)
    options!(opts, [:format, :attribute, :path_prefix, :path_pattern, :value_pattern], meta, file)

    format = resolve_format!(Keyword.get(opts, :format), date_formats, meta, file)

    %{
      type: :selector,
      selectors: selector!(selector, meta, file),
      attribute: optional_string!(opts, :attribute, meta, file),
      format: format,
      prefix: optional_path_prefix!(opts, meta, file),
      path_pattern: optional_regex!(opts, :path_pattern, meta, file),
      value_pattern: optional_regex!(opts, :value_pattern, meta, file)
    }
  end

  def parse_rule!({:date_from_json, meta, [selector, opts]}, file, _date_formats)
      when is_binary(selector) and is_list(opts) do
    ensure_floki!(file, meta)

    options!(
      opts,
      [:id_field, :date_field, :path_prefix, :path_pattern, :object_path, :id_prefix, :match],
      meta,
      file
    )

    object_path = object_path!(Keyword.get(opts, :object_path), meta, file)

    id_field =
      if Keyword.has_key?(opts, :id_field), do: required_string!(opts, :id_field, meta, file)

    id_prefix = optional_string!(opts, :id_prefix, meta, file)

    if id_prefix && is_nil(id_field) do
      error!(file, meta, "id_prefix requires id_field")
    end

    prefix = optional_path_prefix!(opts, meta, file)

    {guard_pattern, config_pattern} =
      if id_field do
        {nil, id_path_pattern!(Keyword.get(opts, :path_pattern), meta, file)}
      else
        {optional_regex!(opts, :path_pattern, meta, file), nil}
      end

    %{
      type: :json,
      prefix: prefix,
      path_pattern: guard_pattern,
      id_path_pattern: config_pattern,
      config: %{
        selectors: selector!(selector, meta, file),
        object_path: object_path,
        id_prefix: id_prefix,
        id_field: id_field,
        date_fields: date_fields!(opts, meta, file),
        match: optional_match!(opts, meta, file)
      }
    }
  end

  def parse_rule!({:date_from_script_list, meta, [list, opts]}, file, _date_formats)
      when is_binary(list) and is_list(opts) do
    ensure_floki!(file, meta)
    options!(opts, [:id_field, :date_field, :path_pattern], meta, file)
    identifier!(list, meta, file)

    %{
      type: :script_list,
      prefix: nil,
      path_pattern: id_path_pattern!(Keyword.get(opts, :path_pattern), meta, file),
      entry_pattern: script_entry_pattern!(list, meta, file),
      config: %{
        id_field: identifier!(Keyword.get(opts, :id_field), meta, file),
        date_field: identifier!(Keyword.get(opts, :date_field), meta, file)
      }
    }
  end

  def parse_rule!({name, meta, _args}, file, _date_formats) do
    error!(file, meta, "invalid #{name} rule arguments")
  end

  defp ensure_floki!(file, meta) do
    unless Code.ensure_loaded?(Floki) do
      error!(file, meta, "HTML date rules require the optional :floki dependency")
    end
  end

  defp resolve_format!(format, custom_formats, meta, file) do
    cond do
      format in DateHelpers.builtin_formats() ->
        format

      is_atom(format) and Map.has_key?(custom_formats, format) ->
        Map.fetch!(custom_formats, format)

      true ->
        allowed =
          (DateHelpers.builtin_formats() ++ Map.keys(custom_formats))
          |> Enum.uniq()
          |> Enum.map_join(", ", &inspect/1)

        error!(file, meta, "date_from requires format from: #{allowed}")
    end
  end

  defp options!(opts, allowed, meta, file) do
    keys = if Keyword.keyword?(opts), do: Keyword.keys(opts), else: nil

    if !(is_list(keys) and Enum.all?(keys, &(&1 in allowed)) and
           length(keys) == length(Enum.uniq(keys))) do
      error!(file, meta, "expected unique options from: #{Enum.join(allowed, ", ")}")
    end
  end

  defp object_path!(path, meta, file) do
    if is_list(path) and Enum.all?(path, &(is_binary(&1) or &1 == :*)) do
      path
    else
      error!(file, meta, "object_path requires a literal list of string keys or :* wildcards")
    end
  end

  defp identifier!(value, meta, file) do
    if is_binary(value) and Regex.match?(@identifier_regex, value) do
      value
    else
      error!(file, meta, "list and field names require literal JavaScript identifiers")
    end
  end

  defp id_path_pattern!(value, meta, file) do
    case compile_regex(value) do
      {:ok, pattern} ->
        if "id" in Regex.names(pattern) do
          pattern
        else
          error!(file, meta, "path_pattern requires a named id capture")
        end

      {:error, reason} ->
        error!(file, meta, "invalid path_pattern: #{reason}")
    end
  end

  defp optional_regex!(opts, key, meta, file) do
    case Keyword.fetch(opts, key) do
      :error ->
        nil

      {:ok, value} ->
        case compile_regex(value) do
          {:ok, pattern} -> pattern
          {:error, reason} -> error!(file, meta, "invalid #{key}: #{reason}")
        end
    end
  end

  defp compile_regex(value) when is_binary(value) and value != "" do
    case Regex.compile(value) do
      {:ok, pattern} -> {:ok, pattern}
      {:error, {reason, _pos}} -> {:error, reason}
    end
  end

  defp compile_regex({:sigil_r, _, [{:<<>>, _, [source]}, flags]})
       when is_binary(source) and is_list(flags) do
    case Regex.compile(source, List.to_string(flags)) do
      {:ok, pattern} -> {:ok, pattern}
      {:error, {reason, _pos}} -> {:error, reason}
    end
  end

  defp compile_regex(_value),
    do: {:error, "expected a non-empty literal regex string or ~r sigil"}

  defp optional_string!(opts, key, meta, file) do
    case Keyword.fetch(opts, key) do
      :error -> nil
      {:ok, value} when is_binary(value) and value != "" -> value
      _ -> error!(file, meta, "#{key} expects a non-empty literal string")
    end
  end

  defp required_string!(opts, key, meta, file) do
    optional_string!(opts, key, meta, file) || error!(file, meta, "#{key} is required")
  end

  defp optional_path_prefix!(opts, meta, file) do
    prefix = optional_string!(opts, :path_prefix, meta, file)

    if prefix && not String.starts_with?(prefix, "/") do
      error!(file, meta, "path_prefix must start with /")
    end

    prefix
  end

  defp date_fields!(opts, meta, file) do
    case Keyword.fetch(opts, :date_field) do
      {:ok, value} when is_binary(value) and value != "" ->
        [value]

      {:ok, values} when is_list(values) and values != [] ->
        validate_unique_strings!(values, meta, file)

      _ ->
        error!(file, meta, "date_field is required")
    end
  end

  defp validate_unique_strings!(values, meta, file) do
    if Enum.all?(values, &(is_binary(&1) and &1 != "")) and
         length(values) == length(Enum.uniq(values)) do
      values
    else
      error!(file, meta, "date_field expects a non-empty literal string or unique string list")
    end
  end

  defp optional_match!(opts, meta, file) do
    case Keyword.fetch(opts, :match) do
      :error ->
        []

      {:ok, {:%{}, _, pairs}} when pairs != [] ->
        if Enum.all?(pairs, &valid_match_pair?/1) do
          pairs
        else
          error!(file, meta, "match expects a non-empty literal map of non-empty strings")
        end

      _ ->
        error!(file, meta, "match expects a non-empty literal map of non-empty strings")
    end
  end

  defp valid_match_pair?({key, value})
       when is_binary(key) and key != "" and is_binary(value) and value != "",
       do: true

  defp valid_match_pair?(_pair), do: false

  if Code.ensure_loaded?(Floki) do
    defp script_entry_pattern!(list, _meta, _file), do: ScriptList.entry_pattern(list)

    defp selector!(selector, meta, file) do
      if String.trim(selector) == "", do: error!(file, meta, "CSS selector cannot be empty")

      try do
        SelectorParser.parse(selector)
      rescue
        error -> error!(file, meta, "invalid CSS selector: #{Exception.message(error)}")
      end
    end
  else
    defp script_entry_pattern!(_list, meta, file) do
      error!(file, meta, "HTML date rules require the optional :floki dependency")
    end

    defp selector!(_selector, meta, file) do
      error!(file, meta, "HTML date rules require the optional :floki dependency")
    end
  end

  defp error!(file, meta, description) do
    raise CompileError, file: file, line: Keyword.get(meta, :line, 1), description: description
  end
end
