defmodule GhostLine.Compiler do
  @moduledoc """
  Compiles a parsed `%GhostLine.Ruleset{}` into BEAM functions in the calling module.
  """

  alias GhostLine.Compiler.{DateExtractor, Guards, Metadata, RegexTable, URLCleaner}
  alias GhostLine.Date, as: DateHelpers
  alias GhostLine.Parser

  @allowed_opts [
    :rules,
    :source,
    :match_www,
    :default_allow,
    :extra_allowed_hosts,
    :date_formats,
    :min_date_year
  ]
  @www_sections [:url_cleaning, :guards, :dates, :tags, :meta]

  @doc false
  def compile_module!(opts, caller_file) do
    validate_opts!(opts)

    parser_opts =
      Keyword.take(opts, [:extra_allowed_hosts, :date_formats])

    ruleset =
      case {Keyword.fetch(opts, :rules), Keyword.fetch(opts, :source)} do
        {{:ok, paths}, :error} ->
          Parser.parse_files!(paths, parser_opts)

        {:error, {:ok, source}} when is_binary(source) ->
          Parser.parse_string!(source, caller_file, parser_opts)

        _ ->
          raise ArgumentError, "GhostLine requires either :rules or :source (not both)"
      end

    {regex_index, regexes} = RegexTable.collect(ruleset)
    compile_opts = build_compile_opts(opts)

    external_resources =
      Enum.map(ruleset.files, fn file ->
        quote(do: @external_resource(unquote(file)))
      end)

    quote do
      unquote_splicing(external_resources)
      unquote(RegexTable.generate(regexes))
      unquote(URLCleaner.generate(ruleset, regex_index, compile_opts))
      unquote(Guards.generate(ruleset, regex_index, compile_opts))
      unquote(DateExtractor.generate(ruleset, regex_index, compile_opts))
      unquote(Metadata.generate(ruleset, compile_opts))
    end
  end

  defp validate_opts!(opts) do
    if !Keyword.keyword?(opts) do
      raise ArgumentError, "GhostLine options must be a keyword list"
    end

    unknown = Keyword.keys(opts) -- @allowed_opts

    if unknown != [] do
      raise ArgumentError,
            "unknown GhostLine options: #{inspect(unknown)} (allowed: #{inspect(@allowed_opts)})"
    end
  end

  defp build_compile_opts(opts) do
    www_sections = parse_match_www!(Keyword.get(opts, :match_www, false))
    default_allow? = Keyword.get(opts, :default_allow, false)
    min_date_year = Keyword.get(opts, :min_date_year, DateHelpers.default_min_year())

    if !is_boolean(default_allow?) do
      raise ArgumentError, "default_allow must be a boolean"
    end

    if !is_integer(min_date_year) do
      raise ArgumentError, "min_date_year must be an integer"
    end

    [
      match_www_url_cleaning?: :url_cleaning in www_sections,
      match_www_guards?: :guards in www_sections,
      match_www_dates?: :dates in www_sections,
      match_www_tags?: :tags in www_sections,
      match_www_meta?: :meta in www_sections,
      default_allow?: default_allow?,
      min_date_year: min_date_year
    ]
  end

  defp parse_match_www!(false), do: []
  defp parse_match_www!(true), do: @www_sections

  defp parse_match_www!(list) when is_list(list) do
    if Enum.all?(list, &(&1 in @www_sections)) do
      list
    else
      raise ArgumentError,
            "match_www list entries must be in #{inspect(@www_sections)}, got: #{inspect(list)}"
    end
  end

  defp parse_match_www!(other) do
    raise ArgumentError,
          "match_www must be a boolean or list of #{inspect(@www_sections)}, got: #{inspect(other)}"
  end
end
