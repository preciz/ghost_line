defmodule GhostLine.Compiler do
  @moduledoc """
  Compiles a parsed `%GhostLine.Ruleset{}` into BEAM functions in the calling module.
  """

  alias GhostLine.Compiler.{DateExtractor, Guards, Metadata, PatternTable, URLCleaner}
  alias GhostLine.Date, as: DateHelpers
  alias GhostLine.Parser

  @allowed_opts [
    :rules,
    :source,
    :match_www,
    :default_policy,
    :allow_hosts,
    :date_formats,
    :min_date_year,
    :allow_future_dates
  ]
  @www_sections [:url_cleaning, :guards, :dates, :tags, :meta]

  @doc false
  def compile_module!(opts, caller_file) do
    validate_opts!(opts)

    parser_opts =
      Keyword.take(opts, [:allow_hosts, :date_formats])

    ruleset =
      case {Keyword.fetch(opts, :rules), Keyword.fetch(opts, :source)} do
        {{:ok, paths}, :error} ->
          Parser.parse_files!(paths, parser_opts)

        {:error, {:ok, source}} when is_binary(source) ->
          Parser.parse_string!(source, caller_file, parser_opts)

        _ ->
          raise ArgumentError, "GhostLine requires either :rules or :source (not both)"
      end

    {regex_index, regexes, substrings} = PatternTable.collect(ruleset)
    regex_sources = regexes |> Enum.map(& &1.source) |> List.to_tuple()
    compile_opts = build_compile_opts(opts)

    external_resources =
      Enum.map(ruleset.files, fn file ->
        quote(do: @external_resource(unquote(file)))
      end)

    quote do
      unquote_splicing(external_resources)
      unquote(PatternTable.generate(regexes, substrings))
      unquote(URLCleaner.generate(ruleset, regex_index, compile_opts))
      unquote(Guards.generate(ruleset, regex_index, regex_sources, compile_opts))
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
    default_policy = Keyword.get(opts, :default_policy, :deny)
    min_date_year = Keyword.get(opts, :min_date_year, DateHelpers.default_min_year())
    allow_future_dates? = Keyword.get(opts, :allow_future_dates, false)

    if default_policy not in [:allow, :deny] do
      raise ArgumentError,
            "default_policy must be :allow or :deny, got: #{inspect(default_policy)}"
    end

    if !is_integer(min_date_year) do
      raise ArgumentError, "min_date_year must be an integer"
    end

    if !is_boolean(allow_future_dates?) do
      raise ArgumentError, "allow_future_dates must be a boolean"
    end

    [
      match_www_url_cleaning?: :url_cleaning in www_sections,
      match_www_guards?: :guards in www_sections,
      match_www_dates?: :dates in www_sections,
      match_www_tags?: :tags in www_sections,
      match_www_meta?: :meta in www_sections,
      default_policy: default_policy,
      min_date_year: min_date_year,
      allow_future_dates?: allow_future_dates?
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
