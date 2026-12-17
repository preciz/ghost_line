defmodule GhostLine.PropertiesTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias GhostLine.Date, as: DateHelpers
  alias GhostLine.Guard
  alias GhostLine.Parser
  alias GhostLine.URL

  @german_month_names {
    "Januar",
    "Februar",
    "März",
    "April",
    "Mai",
    "Juni",
    "Juli",
    "August",
    "September",
    "Oktober",
    "November",
    "Dezember"
  }

  @english_month_names {
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December"
  }

  defmodule PropRules do
    use GhostLine,
      match_www: [:guards, :tags, :meta],
      source: ~S"""
      global do
        drop_query_prefixes ["utm_", "fbclid"]
        drop_query_params ["ref"]
        drop_empty_query_parts()
        rewrite_path ~r/;jsessionid=[A-Z0-9]+/, ""
        deny_extensions [".jpg", ".png", ".css"]
        deny_url_fragments ["/print/", "datenschutz"]
        deny_query_prefixes ["ical="]
        deny_path ~r{/(?:embed|vcard)/?$}i
        max_path_segments 8
        allow_path_years min: 1990, max_future_years: 1
      end

      host "www.example.com" do
        drop_query_params ["session"]
        keep_query_params ["utm_id"], path_prefix: "/keep/"
        drop_query_params ["page"], path_prefix: "/list/"
        rewrite_path ~r{^/amp/(.*)$}, "/\1"
        drop_fragment()
        allow_all()
        deny_path ~r{^/private/}
        deny_query ~r{draft=true}
        tags [:news, :crawl_html]
        meta :rate_limit_ms, 1_500
      end

      host "banned.example.com" do
        deny_all()
        tag :blocked
      end

      host_wildcard "*.region.example.org" do
        drop_query_params ["wparam"]
        allow_all()
        tag :municipality
        meta :region, true
      end
      """
  end

  # -- Generators --

  defp label_gen do
    StreamData.string([?a..?z, ?0..?9], min_length: 1, max_length: 8)
  end

  defp host_gen do
    gen all(labels <- StreamData.list_of(label_gen(), min_length: 2, max_length: 5)) do
      Enum.join(labels, ".")
    end
  end

  defp random_case_gen(str) do
    chars = String.graphemes(str)

    gen all(flips <- StreamData.list_of(StreamData.boolean(), length: length(chars))) do
      chars
      |> Enum.zip(flips)
      |> Enum.map_join(fn
        {ch, true} -> String.upcase(ch)
        {ch, false} -> String.downcase(ch)
      end)
    end
  end

  defp safe_param_key_gen do
    StreamData.member_of(["id", "q", "lang", "view", "sort", "tag"])
  end

  defp dropped_param_key_gen do
    StreamData.member_of(["utm_source", "utm_medium", "fbclid", "ref", "session"])
  end

  defp encoded_value_gen do
    StreamData.member_of([
      "hello%20world",
      "a+b",
      "123",
      "foo%2Fbar",
      "x=1",
      "plain",
      "m%C3%BCnchen"
    ])
  end

  defp path_segment_gen do
    StreamData.string([?a..?z, ?0..?9, ?-, ?_], min_length: 1, max_length: 10)
  end

  defp path_gen do
    gen all(segments <- StreamData.list_of(path_segment_gen(), min_length: 0, max_length: 10)) do
      case segments do
        [] -> "/"
        list -> "/" <> Enum.join(list, "/")
      end
    end
  end

  defp valid_date_gen do
    today = Date.utc_today()
    min_date = ~D[1990-01-01]
    days = Date.diff(today, min_date)

    gen all(offset <- StreamData.integer(0..days)) do
      Date.add(min_date, offset)
    end
  end

  # -- 1. URL cleaning properties --

  describe "URL cleaning properties" do
    property "clean_url/1 is idempotent and keeps URL and URI in sync" do
      check all(
              host <-
                StreamData.member_of(["www.example.com", "a.region.example.org", "other.test"]),
              path <- path_gen(),
              prefix <- StreamData.member_of(["", "/amp", "/keep", "/list"]),
              kept_pairs <-
                StreamData.list_of({safe_param_key_gen(), encoded_value_gen()}, max_length: 4),
              dropped_pairs <-
                StreamData.list_of({dropped_param_key_gen(), encoded_value_gen()}, max_length: 4),
              fragment <- StreamData.member_of([nil, "top", "section-1"])
            ) do
        raw_pairs =
          (kept_pairs ++ dropped_pairs)
          |> Enum.map(fn {k, v} -> "#{k}=#{v}" end)
          |> Enum.intersperse("")

        query = if raw_pairs == [], do: "", else: "?" <> Enum.join(raw_pairs, "&")
        frag = if fragment, do: "#" <> fragment, else: ""
        url = "https://#{host}#{prefix}#{path}#{query}#{frag}"

        {cleaned1, uri1} = PropRules.clean_url(url)
        {cleaned2, uri2} = PropRules.clean_url(cleaned1)

        assert cleaned2 == cleaned1
        assert uri2 == uri1
        assert URI.parse(cleaned1).query == uri1.query
        assert URI.parse(cleaned1).path == uri1.path
      end
    end

    property "clean_url/1 preserves exact percent-encoding of kept query values" do
      check all(
              key <- safe_param_key_gen(),
              val <- encoded_value_gen(),
              dropped <- dropped_param_key_gen()
            ) do
        url = "https://www.example.com/news?#{dropped}=1&#{key}=#{val}&utm_x=2"
        {cleaned, uri} = PropRules.clean_url(url)

        assert cleaned == "https://www.example.com/news?#{key}=#{val}"
        assert uri.query == "#{key}=#{val}"
      end
    end

    property "keep_query_params overrides global drop only on matching path_prefix" do
      check all(
              val <- encoded_value_gen(),
              suffix <- path_segment_gen()
            ) do
        kept_url = "https://www.example.com/keep/#{suffix}?utm_id=#{val}&utm_source=x"
        dropped_url = "https://www.example.com/other/#{suffix}?utm_id=#{val}&utm_source=x"

        {kept_cleaned, _} = PropRules.clean_url(kept_url)
        {dropped_cleaned, _} = PropRules.clean_url(dropped_url)

        assert kept_cleaned == "https://www.example.com/keep/#{suffix}?utm_id=#{val}"
        assert dropped_cleaned == "https://www.example.com/other/#{suffix}"
      end
    end
  end

  # -- 2. Global guard differential & crash-freedom properties --

  describe "Global guard properties" do
    property "Guard.allow_segments?/2 agrees with String.split reference" do
      check all(
              parts <-
                StreamData.list_of(
                  StreamData.one_of([path_segment_gen(), StreamData.constant("")]),
                  max_length: 14
                ),
              max <- StreamData.integer(1..10)
            ) do
        path = "/" <> Enum.join(parts, "/")
        expected = path |> String.split("/", trim: true) |> length() <= max
        assert Guard.allow_segments?(path, max) == expected
      end
    end

    property "Guard.allow_fragments?/2 and allow_url?/1 never raise on malformed encodings" do
      check all(
              raw <- StreamData.string(:ascii, max_length: 40),
              pct <- StreamData.member_of(["", "%ZZ", "%2", "%", "%2Fprint%2F"])
            ) do
        candidate = "/" <> raw <> pct
        assert is_boolean(Guard.allow_fragments?(candidate, ["/print/", "datenschutz"]))
        assert is_boolean(PropRules.allow_url?("https://www.example.com" <> candidate))
      end
    end
  end

  # -- 3. Host normalization & precedence properties --

  describe "Host normalization and precedence properties" do
    property "host lookups are case-insensitive across guards, tags, meta, and URL cleaning" do
      check all(
              base <-
                StreamData.member_of([
                  "www.example.com",
                  "example.com",
                  "sub.region.example.org",
                  "banned.example.com"
                ]),
              mixed <- random_case_gen(base),
              path <- path_gen()
            ) do
        assert PropRules.allow_url?("https://#{mixed}#{path}") ==
                 PropRules.allow_url?("https://#{base}#{path}")

        assert PropRules.tags(mixed) == PropRules.tags(base)
        assert PropRules.meta(mixed) == PropRules.meta(base)

        {clean_mixed, _} = PropRules.clean_url("https://#{mixed}#{path}?utm_a=1&session=2&id=3")
        {clean_base, _} = PropRules.clean_url("https://#{base}#{path}?utm_a=1&session=2&id=3")
        assert String.downcase(clean_mixed) == String.downcase(clean_base)
      end
    end

    property "deny_all rejects every path and query" do
      check all(
              path <- path_gen(),
              key <- safe_param_key_gen(),
              val <- encoded_value_gen()
            ) do
        refute PropRules.allow_url?("https://banned.example.com#{path}?#{key}=#{val}")
      end
    end

    property "URL.wildcard_suffixes/1 returns strictly shorter dot-containing proper suffixes" do
      check all(host <- host_gen()) do
        suffixes = URL.wildcard_suffixes(host)

        Enum.each(suffixes, fn suffix ->
          assert String.ends_with?(host, "." <> suffix)
          assert String.contains?(suffix, ".")
          assert byte_size(suffix) < byte_size(host)
        end)

        lengths = Enum.map(suffixes, &byte_size/1)
        assert lengths == Enum.sort(lengths, :desc)
      end
    end
  end

  # -- 4. Date parsing round-trips & bounds --

  describe "Date parsing properties" do
    property "round-trips valid dates across all built-in formats with surrounding text" do
      check all(
              date <- valid_date_gen(),
              format <- StreamData.member_of([:iso8601, :dmy, :mdy, :dmy_de, :dmy_en]),
              prefix <- StreamData.member_of(["", "Published: ", "Stand "]),
              suffix <- StreamData.member_of(["", " | News", " 10:30"])
            ) do
        formatted = format_date(date, format)
        assert DateHelpers.parse(prefix <> formatted <> suffix, format) == date
      end
    end

    property "never raises on arbitrary strings and always respects min_year..today bounds" do
      today = Date.utc_today()

      check all(
              input <- StreamData.string(:printable, max_length: 40),
              format <- StreamData.member_of([:iso8601, :dmy, :mdy, :dmy_de, :dmy_en])
            ) do
        case DateHelpers.parse(input, format) do
          nil ->
            assert true

          %Date{} = date ->
            assert date.year >= DateHelpers.default_min_year()
            refute Date.after?(date, today)
        end
      end
    end
  end

  # -- 5. Parser split-file equivalence --

  describe "Parser split-file equivalence" do
    property "merging rules across two files matches parsing one combined file" do
      check all(
              host <- host_gen(),
              param <- safe_param_key_gen(),
              tag <- StreamData.member_of([:news, :municipality, :crawl_html]),
              rate <- StreamData.integer(100..5_000)
            ) do
        part1 = """
        host "#{host}" do
          drop_query_params ["#{param}"]
          tag :#{tag}
        end
        """

        part2 = """
        host "#{host}" do
          allow_all()
          meta :rate_ms, #{rate}
        end
        """

        combined = """
        host "#{host}" do
          drop_query_params ["#{param}"]
          tag :#{tag}
          allow_all()
          meta :rate_ms, #{rate}
        end
        """

        id = System.unique_integer([:positive])
        tmp = System.tmp_dir!()
        f1 = Path.join(tmp, "gl_prop_1_#{id}.exs")
        f2 = Path.join(tmp, "gl_prop_2_#{id}.exs")
        fc = Path.join(tmp, "gl_prop_c_#{id}.exs")

        try do
          File.write!(f1, part1)
          File.write!(f2, part2)
          File.write!(fc, combined)

          split = Parser.parse_files!([f1, f2])
          single = Parser.parse_files!(fc)

          assert %{split | files: []} == %{single | files: []}
        after
          File.rm(f1)
          File.rm(f2)
          File.rm(fc)
        end
      end
    end
  end

  defp format_date(%Date{year: y, month: m, day: d}, :iso8601) do
    Date.to_iso8601(Date.new!(y, m, d))
  end

  defp format_date(%Date{year: y, month: m, day: d}, :dmy), do: "#{d}.#{m}.#{y}"
  defp format_date(%Date{year: y, month: m, day: d}, :mdy), do: "#{m}/#{d}/#{y}"

  defp format_date(%Date{year: y, month: m, day: d}, :dmy_de) do
    "#{d}. #{elem(@german_month_names, m - 1)} #{y}"
  end

  defp format_date(%Date{year: y, month: m, day: d}, :dmy_en) do
    "#{d} #{elem(@english_month_names, m - 1)} #{y}"
  end
end
