# GhostLine

[![CI](https://github.com/preciz/ghost_line/actions/workflows/ci.yml/badge.svg)](https://github.com/preciz/ghost_line/actions/workflows/ci.yml)
[![Hex.pm](https://img.shields.io/hexpm/v/ghost_line.svg)](https://hex.pm/packages/ghost_line)
[![HexDocs](https://img.shields.io/badge/docs-hexdocs-blue.svg)](https://hexdocs.pm/ghost_line)
[![License](https://img.shields.io/hexpm/l/ghost_line.svg)](https://github.com/preciz/ghost_line/blob/main/LICENSE)

Compile-time declarative DSL for web crawler rules in Elixir.

`GhostLine` compiles literal `.exs` rule files into fast BEAM pattern-matching
functions for URL cleaning, crawl scope guards, HTML publication-date
extraction, and per-host tags and metadata.

## Why GhostLine

* **Zero runtime state:** No GenServers, no ETS tables, and no caches to warm or
  invalidate. All lookups compile to direct BEAM clauses.
* **Safe literal parser:** Parses `.exs` files with `Code.string_to_quoted!/2`
  without evaluating Elixir code. Invalid regexes, bad CSS selectors, or
  duplicate groups fail `mix compile` with file and line numbers.
* **Single or split rule files:** Put all rules for a host in one file, or split
  URL cleaning, date rules, and host guards across separate files that merge at
  compile time.
* **OTP-safe regex cache:** All compiled regexes are deduplicated and imported
  once on `@on_load` into a versioned `:persistent_term`.
* **Minimal dependencies:** Zero required dependencies (uses built-in `JSON`).
  Add `:floki` only if you use HTML date extraction rules.

## Installation

Add `ghost_line` to your dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:ghost_line, "~> 0.1.0"},
    # Optional: required only for HTML date extraction rules
    {:floki, "~> 0.37"}
  ]
end
```

## Quick Start

Create a rule file such as `priv/crawl_rules.exs`:

```elixir
global do
  # URL cleaning
  drop_query_prefixes ["utm_", "fbclid", "gclid"]
  drop_empty_query_parts()
  rewrite_path ~r/;jsessionid=[A-Z0-9]+/, ""

  # Global crawl guards
  deny_extensions [".jpg", ".png", ".css", ".js"]
  deny_url_fragments ["/print/", "/ical/"]
  deny_query_prefixes ["ical="]
  deny_path ~r{/(?:embed|vcard)/?$}i
  max_path_segments 15
  allow_path_years min: 1990, max_future_years: 1
end

host "www.example.com" do
  # URL cleaning
  drop_query_params ["ref"]
  keep_query_params ["id"], path_prefix: "/articles/"
  rewrite_path ~r{^/amp/(.*)$}, "/\\1"

  # Crawl scope
  allow_path ~r{^/articles/}
  deny_path ~r{^/articles/archive/}
  deny_query ~r/page=\d{3,}/

  # HTML publication date
  date_from "meta[property='article:published_time']",
    attribute: "content",
    format: :iso8601,
    path_prefix: "/articles/"

  # Tags and custom metadata
  tags [:news, :crawl_html]
  meta :rate_limit_ms, 2_000
end

host_wildcard "*.example.org" do
  allow_all()
  tag :municipality
end

host_contains "cdn.example" do
  drop_query_params ["v"]
end
```

Compile the rules into a module:

```elixir
defmodule MyApp.CrawlRules do
  use GhostLine,
    rules: "priv/crawl_rules.exs",
    match_www: [:guards, :tags, :meta]
end
```

Use the generated functions:

```elixir
# URL cleaning (preserves original query encoding)
{"https://www.example.com/articles/1?id=42", %URI{}} =
  MyApp.CrawlRules.clean_url("https://www.example.com/amp/articles/1?utm_source=x&id=42&ref=home")

# Crawl scope guards
true = MyApp.CrawlRules.allow_url?("https://www.example.com/articles/1")
false = MyApp.CrawlRules.allow_url?("https://www.example.com/articles/archive/1")
["www.example.com"] = MyApp.CrawlRules.allowed_hosts()
["*.example.org"] = MyApp.CrawlRules.wildcard_hosts()

# HTML publication-date extraction (requires :floki)
{:ok, tree} = Floki.parse_document(html)
~D[2026-03-14] = MyApp.CrawlRules.extract_date(tree, "https://www.example.com/articles/1")

# Tags and metadata
true = MyApp.CrawlRules.tagged?("www.example.com", :news)
["www.example.com"] = MyApp.CrawlRules.hosts_with_tag(:news)
2_000 = MyApp.CrawlRules.meta("www.example.com", :rate_limit_ms)
```

## Rule Precedence

* **Exact host** (`host "www.example.com"`) takes highest precedence.
* **Optional `www.` match** (`match_www: ...`) checks the alternate `www.` form
  when no exact host rule exists for that section.
* **Wildcard host** (`host_wildcard "*.example.com"`) checks parent domain
  suffixes from most specific to least specific.
* **Substring host** (`host_contains "example.com"`) applies to URL cleaning in
  declaration order when no exact or wildcard rule matched.
* **Global rules** (`global do ... end`) apply to every URL.

## License

MIT License. See [LICENSE](LICENSE).
