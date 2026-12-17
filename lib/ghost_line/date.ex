defmodule GhostLine.Date do
  @moduledoc """
  Runtime helpers for compiled HTML publication-date extraction rules.

  Built-in formats:
  * `:iso8601` — `YYYY-MM-DD` (with optional time and timezone offset)
  * `:dmy` — `D.M.YYYY`
  * `:mdy` — `M/D/YYYY`
  * `:dmy_de` — `D. <German month> YYYY`
  * `:dmy_en` — `D <English month> YYYY` or `<English month> D, YYYY`

  Dates before `min_year` (default `1990`), future dates, and invalid calendar
  dates return `nil`.
  """

  @default_min_year 1990

  @german_months ~w(januar februar märz april mai juni juli august september oktober november dezember)
                 |> Enum.with_index(1)
                 |> Map.new()

  @english_months %{
    "january" => 1,
    "jan" => 1,
    "february" => 2,
    "feb" => 2,
    "march" => 3,
    "mar" => 3,
    "april" => 4,
    "apr" => 4,
    "may" => 5,
    "june" => 6,
    "jun" => 6,
    "july" => 7,
    "jul" => 7,
    "august" => 8,
    "aug" => 8,
    "september" => 9,
    "sep" => 9,
    "sept" => 9,
    "october" => 10,
    "oct" => 10,
    "november" => 11,
    "nov" => 11,
    "december" => 12,
    "dec" => 12
  }

  @dmy_regex ~r/\b(\d{1,2})\.(\d{1,2})\.(\d{4})\b/
  @mdy_regex ~r/\b(\d{1,2})\/(\d{1,2})\/(\d{4})\b/
  @iso_regex ~r/\b(\d{4})-(\d{2})-(\d{2})(?!\d)/
  @dmy_de_regex ~r/(*UCP)\b([0-9]{1,2})\.\s+(Januar|Februar|März|April|Mai|Juni|Juli|August|September|Oktober|November|Dezember)\s+([0-9]{4})\b/iu
  @dmy_en_regex ~r/\b([0-9]{1,2})\s+(January|Jan\.?|February|Feb\.?|March|Mar\.?|April|Apr\.?|May|June|Jun\.?|July|Jul\.?|August|Aug\.?|September|Sept?\.?|October|Oct\.?|November|Nov\.?|December|Dec\.?),?\s+([0-9]{4})\b/i
  @mdy_en_regex ~r/\b(January|Jan\.?|February|Feb\.?|March|Mar\.?|April|Apr\.?|May|June|Jun\.?|July|Jul\.?|August|Aug\.?|September|Sept?\.?|October|Oct\.?|November|Nov\.?|December|Dec\.?)\s+([0-9]{1,2}),?\s+([0-9]{4})\b/i

  @doc """
  Returns the default minimum valid publication year (`1990`).
  """
  @spec default_min_year() :: integer()
  def default_min_year, do: @default_min_year

  @doc """
  Returns the built-in format names.
  """
  @spec builtin_formats() :: [atom()]
  def builtin_formats, do: [:iso8601, :dmy, :mdy, :dmy_de, :dmy_en]

  if Code.ensure_loaded?(Floki) do
    @doc false
    def extract(html_tree, selectors, attribute, format, value_pattern, min_year) do
      html_tree
      |> Floki.find(selectors)
      |> Enum.find_value(fn element ->
        value =
          case attribute do
            nil -> Floki.text(element, sep: " ")
            name -> element |> Floki.attribute(name) |> List.first()
          end

        if is_nil(value_pattern) or (is_binary(value) and Regex.match?(value_pattern, value)) do
          parse(value, format, min_year)
        end
      end)
    end
  end

  @doc false
  def head_tree([{"html", _, children} | _]), do: direct_head(children)
  def head_tree([{"head", _, _} = head | _]), do: [head]
  def head_tree([_ | rest]), do: head_tree(rest)
  def head_tree([]), do: []

  defp direct_head([{"head", _, _} = head | _]), do: [head]
  defp direct_head([_ | rest]), do: direct_head(rest)
  defp direct_head([]), do: []

  @doc """
  Parses an ISO-8601 date or timestamp string, keeping the publisher's calendar day.
  """
  @spec parse_iso_date(term(), integer()) :: Date.t() | nil
  def parse_iso_date(value, min_year \\ @default_min_year) do
    value |> parse_iso_value() |> valid_date_struct(min_year)
  end

  @doc """
  Returns the date only when every value in `values` resolves to the exact same valid date.
  """
  @spec unique_iso_date([term()], integer()) :: Date.t() | nil
  def unique_iso_date(values, min_year \\ @default_min_year) do
    case values |> Enum.map(&parse_iso_value/1) |> Enum.uniq() do
      [date] -> valid_date_struct(date, min_year)
      _ -> nil
    end
  end

  @doc """
  Parses a date string with a built-in format atom or custom `{module, function}` parser.
  """
  @spec parse(term(), atom() | {module(), atom()}, integer()) :: Date.t() | nil
  def parse(value, format, min_year \\ @default_min_year)

  def parse(value, _format, _min_year) when not is_binary(value), do: nil

  def parse(value, :dmy, min_year) do
    case Regex.run(@dmy_regex, value, capture: :all_but_first) do
      [day, month, year] -> valid_date(year, month, day, min_year)
      nil -> nil
    end
  end

  def parse(value, :mdy, min_year) do
    case Regex.run(@mdy_regex, value, capture: :all_but_first) do
      [month, day, year] -> valid_date(year, month, day, min_year)
      nil -> nil
    end
  end

  def parse(value, :iso8601, min_year) do
    case Regex.run(@iso_regex, value, capture: :all_but_first) do
      [year, month, day] -> valid_date(year, month, day, min_year)
      nil -> nil
    end
  end

  def parse(value, :dmy_de, min_year) do
    case Regex.run(@dmy_de_regex, value, capture: :all_but_first) do
      [day, month, year] ->
        if number = Map.get(@german_months, String.downcase(month)) do
          valid_date(year, Integer.to_string(number), day, min_year)
        end

      nil ->
        nil
    end
  end

  def parse(value, :dmy_en, min_year) do
    parse_dmy_en(value, min_year) || parse_mdy_en(value, min_year)
  end

  def parse(value, {module, function}, min_year)
      when is_atom(module) and is_atom(function) do
    value
    |> then(&apply(module, function, [&1]))
    |> valid_date_struct(min_year)
  end

  defp parse_dmy_en(value, min_year) do
    case Regex.run(@dmy_en_regex, value, capture: :all_but_first) do
      [day, month, year] ->
        month_key = month |> String.trim_trailing(".") |> String.downcase()

        if number = Map.get(@english_months, month_key) do
          valid_date(year, Integer.to_string(number), day, min_year)
        end

      nil ->
        nil
    end
  end

  defp parse_mdy_en(value, min_year) do
    case Regex.run(@mdy_en_regex, value, capture: :all_but_first) do
      [month, day, year] ->
        month_key = month |> String.trim_trailing(".") |> String.downcase()

        if number = Map.get(@english_months, month_key) do
          valid_date(year, Integer.to_string(number), day, min_year)
        end

      nil ->
        nil
    end
  end

  defp valid_date_struct(%Date{year: year} = date, min_year) when year >= min_year do
    if !Date.after?(date, Date.utc_today()), do: date
  end

  defp valid_date_struct(_date, _min_year), do: nil

  defp parse_iso_value(value) when is_binary(value) do
    case Date.from_iso8601(value) do
      {:ok, date} -> date
      _ -> parse_iso_timestamp(value)
    end
  end

  defp parse_iso_value(_value), do: nil

  defp parse_iso_timestamp(value) do
    # Keep the publisher's calendar day, before conversion to UTC.
    with {:ok, _datetime, _offset} <- DateTime.from_iso8601(value),
         {:ok, date} <- value |> binary_part(0, 10) |> Date.from_iso8601() do
      date
    else
      _ -> nil
    end
  end

  defp valid_date(year, month, day, min_year) do
    with year when year >= min_year <- String.to_integer(year),
         {:ok, date} <- Date.new(year, String.to_integer(month), String.to_integer(day)),
         false <- Date.after?(date, Date.utc_today()) do
      date
    else
      _ -> nil
    end
  end
end
