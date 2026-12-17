defmodule GhostLine do
  @moduledoc """
  Compile-time declarative DSL for web crawler rules.

  `GhostLine` parses literal `.exs` rule files with `Code.string_to_quoted!/2`
  (never evaluating code) and compiles them into fast BEAM pattern-matching
  functions in your module.

  One module can compile rules from a single combined file or merge multiple
  files split by concern:

      defmodule MyApp.CrawlRules do
        use GhostLine,
          rules: [
            "priv/crawler/url_cleaning_rules.exs",
            "priv/crawler/article_date_rules.exs",
            "priv/crawler/host_rules.exs"
          ],
          match_www: [:guards, :tags, :meta]
      end

  ## Supported Sections

  1. **URL cleaning:** `clean_url/1`, `clean_url/2`, `clean_query/2`, `clean_path/2`
  2. **Crawl scope guards:** `allow_url?/1`, `allow_global_url?/1`, `host_guard/1`,
     `allowed_hosts/0`, `wildcard_hosts/0`
  3. **HTML publication dates (optional `:floki` dep):** `extract_date/2`
  4. **Host tags and metadata:** `tags/1`, `tagged?/2`, `hosts_with_tag/1`,
     `meta/1`, `meta/2`, `meta/3`, `hosts_with_meta/1`, `hosts_with_meta/2`

  ## Options

  * `:rules` — path string or list of path strings to `.exs` rule files.
  * `:source` — inline DSL string (alternative to `:rules`, useful in tests).
  * `:match_www` — `false` (default), `true`, or a list of sections from
    `[:url_cleaning, :guards, :dates, :tags, :meta]` that treat `"www.host"`
    and `"host"` as interchangeable when an exact match is absent.
  * `:default_allow` — `false` (default-deny allowlist) or `true` (default-allow).
  * `:extra_allowed_hosts` — list of host strings or `{Module, :fun, args}` MFA
    added as `allow_all` hosts at compile time (`deny_all()` and `allow_path` in
    rule files still take precedence). If the MFA reads an external data file,
    add `@external_resource` for that file in the calling module so Mix
    recompiles it on change.
  * `:date_formats` — map of custom format atoms to `{Module, :fun}` parsers
    returning `Date.t() | nil`.
  * `:min_date_year` — minimum valid publication year (default `1990`).
  """

  alias GhostLine.Compiler

  defmacro __using__(opts) do
    {evaluated_opts, _binding} = Code.eval_quoted(opts, [], __CALLER__)
    Compiler.compile_module!(evaluated_opts, __CALLER__.file)
  end
end
