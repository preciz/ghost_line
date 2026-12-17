defmodule GhostLine.URLCleaningTest do
  use ExUnit.Case, async: true

  defmodule CleanerRules do
    use GhostLine,
      source: ~S"""
      global do
        drop_query_prefixes ["utm_", "fbclid"]
        drop_query_params ["ref"]
        drop_empty_query_params()
        rewrite_path ~r/;jsessionid=[A-Z0-9]+/, ""
      end

      host "example.com" do
        drop_query_params ["session"]
        preserve_query_params ["utm_id"], path_prefix: "/keep/"
        preserve_query_params ["ref"], paths: ["/exact"]
        drop_query_params ["page"], path_prefix: "/list/"
        drop_query_prefixes ["sort_"], path_prefix: "/list/"
        rewrite_path ~r{^/amp/(.*)$}, "/\\1"
        truncate_query_at "&tail="
        drop_fragment()
      end

      host "preserve-all.example.com" do
        preserve_query_params ["ref", "utm_campaign"]
      end

      host "path-only.sub.example.org" do
        rewrite_path ~r{^/old/(.*)$}, "/new/\\1"
      end

      host "*.sub.example.org" do
        drop_query_params ["wparam"]
        rewrite_path ~r{^/v1/(.*)$}, "/\\1"
      end
      """
  end

  defmodule WwwCleanerRules do
    use GhostLine,
      match_www: [:url_cleaning],
      source: """
      host "www.example.com" do
        drop_query_params ["foo"]
        drop_fragment()
      end
      """
  end

  test "drops global query params (including bare flags) and prefixes while preserving encoding" do
    url = "https://other.test/path?utm_source=news&q=hello%20world+1&ref=home&fbclid=123&&"
    {cleaned, uri} = CleanerRules.clean_url(url)

    assert cleaned == "https://other.test/path?q=hello%20world+1"
    assert uri.query == "q=hello%20world+1"

    # Bare valueless flags are also dropped by drop_query_params
    bare_url = "https://other.test/path?ref&q=1"
    assert {"https://other.test/path?q=1", %URI{query: "q=1"}} = CleanerRules.clean_url(bare_url)
  end

  test "strips jsessionid via global rewrite_path" do
    url = "https://other.test/docs/file;jsessionid=ABC123?id=5"
    {cleaned, uri} = CleanerRules.clean_url(url)

    assert cleaned == "https://other.test/docs/file?id=5"
    assert uri.path == "/docs/file"
  end

  test "applies host rules, preserve_query_params, scoped drops, rewrite_path, truncate, and fragment" do
    assert {"https://example.com/keep/1?utm_id=9", _} =
             CleanerRules.clean_url("https://example.com/keep/1?utm_id=9&utm_source=x&session=1")

    assert {"https://example.com/exact?ref=keep", _} =
             CleanerRules.clean_url("https://example.com/exact?ref=keep&utm_source=x")

    assert {"https://example.com/list/items?id=1", _} =
             CleanerRules.clean_url(
               "https://example.com/list/items?id=1&page=2&page&sort_by=asc#top"
             )

    assert {"https://example.com/news/1?id=7", _} =
             CleanerRules.clean_url("https://example.com/amp/news/1?id=7&tail=abc#sec")

    assert %URI{query: nil} = GhostLine.URL.truncate_query_at(%URI{query: "&tail=abc"}, "&tail=")
  end

  test "supports host-wide preserve_query_params without path scope" do
    assert {"https://preserve-all.example.com/any?ref=1&utm_campaign=spring&id=2", _} =
             CleanerRules.clean_url(
               "https://preserve-all.example.com/any?ref=1&utm_campaign=spring&utm_source=x&id=2"
             )

    assert {"https://preserve-all.example.com/any?ref&id=2", _} =
             CleanerRules.clean_url("https://preserve-all.example.com/any?ref&utm_source=x&id=2")
  end

  test "preserves fragment when drop_fragment is not configured" do
    url = "https://other.test/path?utm_source=x&id=1#section"
    {cleaned, uri} = CleanerRules.clean_url(url)

    assert cleaned == "https://other.test/path?id=1#section"
    assert uri.fragment == "section"

    all_dropped = "https://other.test/path?utm_source=x#section"

    assert {"https://other.test/path#section", %URI{query: nil, fragment: "section"}} =
             CleanerRules.clean_url(all_dropped)

    unchanged = "https://other.test/path?id=1#section"

    assert {^unchanged, %URI{query: "id=1", fragment: "section"}} =
             CleanerRules.clean_url(unchanged)
  end

  test "matches uppercase host and wildcard host without shadowing unrelated sub-rules" do
    assert {"https://EXAMPLE.COM/news/1", _} =
             CleanerRules.clean_url("https://EXAMPLE.COM/news/1?session=abc#frag")

    assert {"https://a.b.sub.example.org/item?keep=1", _} =
             CleanerRules.clean_url("https://a.b.sub.example.org/v1/item?wparam=1&keep=1")

    # Exact host with only path ops still inherits wildcard query rules
    assert {"https://path-only.sub.example.org/new/item?keep=1", _} =
             CleanerRules.clean_url("https://path-only.sub.example.org/old/item?wparam=1&keep=1")
  end

  test "supports match_www for url cleaning when enabled" do
    assert {"https://example.com/a?bar=1", _} =
             WwwCleanerRules.clean_url("https://example.com/a?foo=1&bar=1#frag")
  end

  test "returns unchanged url when nothing matches" do
    url = "https://plain.test/a/b?x=1"
    assert {^url, %URI{query: "x=1"}} = CleanerRules.clean_url(url)
  end

  test "handles nil query and nil host gracefully" do
    assert {"/relative/path", %URI{host: nil}} = CleanerRules.clean_url("/relative/path")

    assert {"https://example.com", %URI{path: nil}} =
             CleanerRules.clean_url("https://example.com")
  end
end
