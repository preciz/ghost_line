defmodule GhostLine.DateExtractionTest do
  use ExUnit.Case, async: true

  defmodule CustomFormat do
    @german_months ~w(januar februar märz april mai juni juli august september oktober november dezember)
                   |> Enum.with_index(1)
                   |> Map.new()

    @english_months %{
      "january" => 1,
      "february" => 2,
      "march" => 3,
      "april" => 4,
      "may" => 5,
      "june" => 6,
      "july" => 7,
      "august" => 8,
      "september" => 9,
      "oktober" => 10,
      "october" => 10,
      "november" => 11,
      "december" => 12
    }

    def parse_dmy_de(value), do: GhostLine.Date.parse_month_name(value, @german_months)
    def parse_en(value), do: GhostLine.Date.parse_month_name(value, @english_months)
  end

  defmodule DateRules do
    use GhostLine,
      match_www: [:dates],
      date_formats: %{
        dmy_de: {CustomFormat, :parse_dmy_de},
        en_month: {CustomFormat, :parse_en}
      },
      source: """
      host "news.example.com" do
        date_from "head > meta[name='pubdate']",
          attribute: "content",
          format: :iso8601,
          path_prefix: "/articles/"

        date_from ".german-date",
          format: :dmy_de,
          path_pattern: ~r{^/de/},
          value_pattern: ~r{^Stand:}

        date_from ".dmy-date", format: :dmy, path_prefix: "/dmy/"
        date_from ".mdy-date", format: :mdy, path_prefix: "/mdy/"
        date_from ".ymd-date", format: :ymd, path_prefix: "/ymd/"
        date_from ".en-date", format: :en_month, path_prefix: "/en/"
      end

      host "json.example.com" do
        date_from_json "script[type='application/ld+json']",
          object_path: [:*],
          id_field: "url",
          id_prefix: "https://json.example.com",
          date_field: ["datePublished", "dateCreated"],
          path_pattern: ~r{^(?<id>/post/[^/]+)$}

        date_from_json "script#state",
          object_path: ["items", :*],
          date_field: "publishedAt",
          match: %{"type" => "article", "published" => true},
          path_prefix: "/state/"

        date_from_json "script#localized",
          object_path: ["entry"],
          date_field: "date",
          format: :dmy,
          match: %{"version" => 2},
          path_prefix: "/localized/"
      end

      host "*.blog.example.org" do
        date_from "time[datetime]", attribute: "datetime", format: :iso8601
      end
      """
  end

  defmodule FutureDateRules do
    use GhostLine,
      allow_future_dates: true,
      source: """
      host "events.example.com" do
        date_from "time[datetime]", attribute: "datetime", format: :iso8601
      end
      """
  end

  defmodule NoDateRules do
    use GhostLine,
      source: """
      host "example.com" do
        policy :allow
      end
      """
  end

  defp parse(html), do: Floki.parse_document!(html)

  test "extracts selector dates across built-in and custom formats" do
    html = """
    <html>
      <head><meta name="pubdate" content="2025-04-12T10:00:00+02:00"></head>
      <body>
        <span class="german-date">Stand: 3. März 2025</span>
        <span class="dmy-date">14.02.2025</span>
        <span class="mdy-date">02/14/2025</span>
        <span class="ymd-date">2025/06/07</span>
        <span class="en-date">Published March 5, 2025</span>
      </body>
    </html>
    """

    tree = parse(html)

    assert DateRules.extract_date(tree, "https://news.example.com/articles/1") == ~D[2025-04-12]

    assert DateRules.extract_date(tree, "https://www.news.example.com/articles/1") ==
             ~D[2025-04-12]

    assert DateRules.extract_date(tree, "https://news.example.com/de/1") == ~D[2025-03-03]
    assert DateRules.extract_date(tree, "https://news.example.com/dmy/1") == ~D[2025-02-14]
    assert DateRules.extract_date(tree, "https://news.example.com/mdy/1") == ~D[2025-02-14]
    assert DateRules.extract_date(tree, "https://news.example.com/ymd/1") == ~D[2025-06-07]
    assert DateRules.extract_date(tree, "https://news.example.com/en/1") == ~D[2025-03-05]

    # Non-matching value_pattern returns nil
    bad_prefix_tree = parse(~s(<span class="german-date">Updated: 3. März 2025</span>))
    assert DateRules.extract_date(bad_prefix_tree, "https://news.example.com/de/1") == nil

    # Future or pre-1990 dates rejected by default
    old_tree = parse(~s(<head><meta name="pubdate" content="1989-12-31"></head>))
    assert DateRules.extract_date(old_tree, "https://news.example.com/articles/1") == nil

    future_tree = parse(~s(<head><meta name="pubdate" content="2099-01-01"></head>))
    assert DateRules.extract_date(future_tree, "https://news.example.com/articles/1") == nil
  end

  test "extracts dates from JSON script elements with URL ID, match literals, and custom format" do
    html = """
    <script type="application/ld+json">
      [
        {"url": "https://json.example.com/post/other", "datePublished": "2024-01-01"},
        {"url": "https://json.example.com/post/hello", "dateCreated": "2025-05-20T08:00:00+02:00"}
      ]
    </script>
    <script id="state">
      {"items": {
        "a": {"type": "article", "published": false, "publishedAt": "2020-01-01"},
        "b": {"type": "article", "published": true, "publishedAt": "2025-08-19"}
      }}
    </script>
    <script id="localized">
      {"entry": {"version": 2, "date": "14.02.2025"}}
    </script>
    """

    tree = parse(html)
    assert DateRules.extract_date(tree, "https://json.example.com/post/hello") == ~D[2025-05-20]
    assert DateRules.extract_date(tree, "https://json.example.com/state/page") == ~D[2025-08-19]
    assert DateRules.extract_date(tree, "https://json.example.com/localized/1") == ~D[2025-02-14]
    assert DateRules.extract_date(tree, "https://json.example.com/post/missing") == nil

    # Conflicting dates across matching JSON objects return nil
    conflict_tree =
      parse("""
      <script id="state">
        {"items": [
          {"type": "article", "published": true, "publishedAt": "2025-08-19"},
          {"type": "article", "published": true, "publishedAt": "2025-08-20"}
        ]}
      </script>
      """)

    assert DateRules.extract_date(conflict_tree, "https://json.example.com/state/page") == nil
  end

  test "supports allow_future_dates: true" do
    future_tree = parse(~s(<time datetime="2099-05-01">May 1, 2099</time>))

    assert FutureDateRules.extract_date(future_tree, "https://events.example.com/e/1") ==
             ~D[2099-05-01]
  end

  test "supports wildcard hosts and modules without date rules" do
    tree = parse(~s(<time datetime="2025-11-01">Nov 1</time>))
    assert DateRules.extract_date(tree, "https://alice.blog.example.org/p/1") == ~D[2025-11-01]
    assert DateRules.extract_date(tree, nil) == nil
    assert NoDateRules.extract_date(tree, "https://example.com/1") == nil
  end
end
