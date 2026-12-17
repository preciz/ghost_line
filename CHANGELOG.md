# Changelog

## 0.2.0 (2026-12-17)

* Packed compiled host lookup tables, regexes, and `deny_substrings` patterns into a single compressed `@on_load` `:persistent_term` runtime table, keeping generated modules fixed-size and speeding up compilation for large rulesets (~7.6x faster at 78k hosts).
* Made `:floki` a required dependency and removed conditional Floki compilation guards.
* Improved parser speed for multi-host blocks and `allow_hosts` validation.

## 0.1.0 (2026-12-17)

* Initial release.
* Safe, non-evaluating compile-time DSL for single or multi-file rule definitions with unified `host` blocks (supporting exact hosts and `"*.domain.tld"` wildcards).
* Compiled URL cleaning rules (`drop_query_params`, `drop_query_prefixes`, `preserve_query_params`, `drop_empty_query_params`, `rewrite_path`, `truncate_query_at`, `drop_fragment`).
* Compiled global and per-host/wildcard crawl scope guards (`default_policy`, `policy :allow | :deny`, `allow_hosts`, `deny_extensions`, `deny_substrings`, `max_path_segments`, `allow_path`, `deny_path`, `deny_query`).
* Compiled HTML publication-date extraction rules (`date_from`, `date_from_json`) with optional `:floki` dependency, custom `:date_formats`, and `:allow_future_dates`.
* Compiled per-host tags and custom literal metadata with reverse indexes (`hosts_with_tag/1`, `hosts_with_meta/1`, `hosts_with_meta/2`).
