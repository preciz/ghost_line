defmodule GhostLine.Date do
  @moduledoc """
  Runtime helpers for compiled HTML publication-date extraction rules.

  Built-in locale-neutral formats:
  * `:iso8601` — `YYYY-MM-DD` (with optional time and timezone offset)
  * `:dmy` — `D.M.YYYY`
  * `:mdy` — `M/D/YYYY`
  * `:ymd` — `YYYY/M/D` or `YYYY.M.D`

  For localized month names (such as German, English, or French), pass custom
  format parsers via `date_formats:` and use `parse_month_name/3`:

      @german_months %{
        "januar" => 1, "februar" => 2, "märz" => 3, "april" => 4,
        "mai" => 5, "juni" => 6, "juli" => 7, "august" => 8,
        "september" => 9, "oktober" => 10, "november" => 11, "dezember" => 12
      }

      def parse_dmy_de(value), do: GhostLine.Date.parse_month_name(value, @german_months)

  Dates before `min_year` (default `1990`), future dates, and invalid calendar
  dates return `nil`.
  """

  @default_min_year 1990

  @dmy_regex ~r/\b(\d{1,2})\.(\d{1,2})\.(\d{4})\b/
  @mdy_regex ~r/\b(\d{1,2})\/(\d{1,2})\/(\d{4})\b/
  @ymd_regex ~r/\b(\d{4})[\/.](\d{1,2})[\/.](\d{1,2})\b/
  @iso_regex ~r/\b(\d{4})-(\d{2})-(\d{2})(?!\d)/
  @dmy_word_regex ~r/(*UCP)\b([0-9]{1,2})\.?\s+([\p{L}]+)\.?,?\s+([0-9]{4})\b/u
  @mdy_word_regex ~r/(*UCP)\b([\p{L}]+)\.?\s+([0-9]{1,2}),?\s+([0-9]{4})\b/u

  @doc """
  Returns the default minimum valid publication year (`1990`).
  """
  @spec default_min_year() :: integer()
  def default_min_year, do: @default_min_year

  @doc """
  Returns the built-in format names.
  """
  @spec builtin_formats() :: [atom()]
  def builtin_formats, do: [:iso8601, :dmy, :mdy, :ymd]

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
  Parses a date containing a localized month name using `months` (`%{lowercase_name => 1..12}`).

  Supports both day-first (`"3. März 2025"`, `"14 Feb 2025"`) and month-first
  (`"March 5, 2025"`, `"Feb. 14, 2025"`) forms.
  """
  @spec parse_month_name(term(), %{optional(String.t()) => 1..12}, integer()) :: Date.t() | nil
  def parse_month_name(value, months, min_year \\ @default_min_year)

  def parse_month_name(value, months, min_year) when is_binary(value) and is_map(months) do
    scan_month_matches(@dmy_word_regex, value, months, min_year, fn [d, m, y] -> {y, m, d} end) ||
      scan_month_matches(@mdy_word_regex, value, months, min_year, fn [m, d, y] -> {y, m, d} end)
  end

  def parse_month_name(_value, _months, _min_year), do: nil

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

  def parse(value, :ymd, min_year) do
    case Regex.run(@ymd_regex, value, capture: :all_but_first) do
      [year, month, day] -> valid_date(year, month, day, min_year)
      nil -> nil
    end
  end

  def parse(value, :iso8601, min_year) do
    case Regex.run(@iso_regex, value, capture: :all_but_first) do
      [year, month, day] -> valid_date(year, month, day, min_year)
      nil -> nil
    end
  end

  def parse(value, {module, function}, min_year)
      when is_atom(module) and is_atom(function) do
    value
    |> then(&apply(module, function, [&1]))
    |> valid_date_struct(min_year)
  end

  defp scan_month_matches(regex, value, months, min_year, extract_ymd) do
    regex
    |> Regex.scan(value, capture: :all_but_first)
    |> Enum.find_value(fn match ->
      {year, month_word, day} = extract_ymd.(match)

      if number = Map.get(months, String.downcase(month_word)) do
        valid_date(year, Integer.to_string(number), day, min_year)
      end
    end)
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
