defmodule GhostLine.DateExtractionTest do
  use ExUnit.Case, async: true

  defmodule CustomFormat do
    def parse_ymd_slash(value) do
      case Regex.run(~r/\b(\d{4})\/(\d{2})\/(\d{2})\b/, value, capture: :all_but_first) do
        [y, m, d] ->
          case Date.new(String.to_integer(y), String.to_integer(m), String.to_integer(d)) do
            {:ok, date} -> date
            _ -> nil
          end

        _ ->
          nil
      end
    end
  end

  defmodule DateRules do
    use GhostLine,
      match_www: [:dates],
      date_formats: %{ymd_slash: {CustomFormat, :parse_ymd_slash}},
      source: """
      host "news.example.com" do
        date_from "head > meta[name='pubdate']",
          attribute: "content",
          format: :iso8601,
          path_prefix: "/articles/"

        date_from ".german-date",
          format: :dmy_de,
          path_pattern: "^/de/",
          value_pattern: "^Stand:"

        date_from ".dmy-date", format: :dmy, path_prefix: "/dmy/"
        date_from ".mdy-date", format: :mdy, path_prefix: "/mdy/"
        date_from ".en-date", format: :dmy_en, path_prefix: "/en/"
        date_from ".custom-date", format: :ymd_slash, path_prefix: "/custom/"
      end

      host "json.example.com" do
        date_from_json "script[type='application/ld+json']",
          object_path: [:*],
          id_field: "url",
          id_prefix: "https://json.example.com",
          date_field: ["datePublished", "dateCreated"],
          path_pattern: "^(?<id>/post/[^/]+)$"

        date_from_json "script#state",
          object_path: ["items", :*],
          date_field: "publishedAt",
          match: %{"type" => "article"},
          path_prefix: "/state/"
      end

      host "script.example.com" do
        date_from_script_list "dataLayer",
          id_field: "articleId",
          date_field: "published",
          path_pattern: "^/a-(?<id>[0-9]+)$"
      end

      host_wildcard "*.blog.example.org" do
        date_from "time[datetime]", attribute: "datetime", format: :iso8601
      end
      """
  end

  defmodule NoDateRules do
    use GhostLine,
      source: """
      host "example.com" do
        allow_all()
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
        <span class="en-date">Published March 5, 2025</span>
        <span class="custom-date">2025/06/07</span>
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
    assert DateRules.extract_date(tree, "https://news.example.com/en/1") == ~D[2025-03-05]
    assert DateRules.extract_date(tree, "https://news.example.com/custom/1") == ~D[2025-06-07]

    # Non-matching value_pattern returns nil
    bad_prefix_tree = parse(~s(<span class="german-date">Updated: 3. März 2025</span>))
    assert DateRules.extract_date(bad_prefix_tree, "https://news.example.com/de/1") == nil

    # Future or pre-1990 dates rejected
    old_tree = parse(~s(<head><meta name="pubdate" content="1989-12-31"></head>))
    assert DateRules.extract_date(old_tree, "https://news.example.com/articles/1") == nil

    future_tree = parse(~s(<head><meta name="pubdate" content="2099-01-01"></head>))
    assert DateRules.extract_date(future_tree, "https://news.example.com/articles/1") == nil
  end

  test "extracts dates from JSON script elements with URL ID and match filters" do
    html = """
    <script type="application/ld+json">
      [
        {"url": "https://json.example.com/post/other", "datePublished": "2024-01-01"},
        {"url": "https://json.example.com/post/hello", "dateCreated": "2025-05-20T08:00:00+02:00"}
      ]
    </script>
    <script id="state">
      {"items": {"a": {"type": "nav", "publishedAt": "2020-01-01"}, "b": {"type": "article", "publishedAt": "2025-08-19"}}}
    </script>
    """

    tree = parse(html)
    assert DateRules.extract_date(tree, "https://json.example.com/post/hello") == ~D[2025-05-20]
    assert DateRules.extract_date(tree, "https://json.example.com/state/page") == ~D[2025-08-19]
    assert DateRules.extract_date(tree, "https://json.example.com/post/missing") == nil

    # Conflicting dates across matching JSON objects return nil
    conflict_tree =
      parse("""
      <script id="state">
        {"items": [
          {"type": "article", "publishedAt": "2025-08-19"},
          {"type": "article", "publishedAt": "2025-08-20"}
        ]}
      </script>
      """)

    assert DateRules.extract_date(conflict_tree, "https://json.example.com/state/page") == nil
  end

  test "extracts dates from script list pushes safely" do
    html = """
    <script>
      dataLayer.push({articleId: '42', published: '2025-09-10T12:00:00Z'});
      dataLayer.push({articleId: '99', published: '2024-01-01'});
    </script>
    """

    tree = parse(html)
    assert DateRules.extract_date(tree, "https://script.example.com/a-42") == ~D[2025-09-10]
    assert DateRules.extract_date(tree, "https://script.example.com/a-77") == nil

    conflict =
      parse("""
      <script>
        dataLayer.push({articleId: '42', published: '2025-09-10'});
        dataLayer.push({articleId: '42', published: '2025-09-11'});
      </script>
      """)

    assert DateRules.extract_date(conflict, "https://script.example.com/a-42") == nil
  end

  test "supports wildcard hosts and modules without date rules" do
    tree = parse(~s(<time datetime="2025-11-01">Nov 1</time>))
    assert DateRules.extract_date(tree, "https://alice.blog.example.org/p/1") == ~D[2025-11-01]
    assert DateRules.extract_date(tree, nil) == nil
    assert NoDateRules.extract_date(tree, "https://example.com/1") == nil
  end
end
