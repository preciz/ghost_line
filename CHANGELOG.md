# Changelog

## 0.1.0 (2026-12-17)

* Initial release.
* Safe, non-evaluating compile-time DSL for single or multi-file rule definitions with unified `host` blocks (supporting exact hosts and `"*.domain.tld"` wildcards).
* Compiled URL cleaning rules (`drop_query_params`, `drop_query_prefixes`, `preserve_query_params`, `drop_empty_query_params`, `rewrite_path`, `truncate_query_at`, `drop_fragment`).
* Compiled global and per-host/wildcard crawl scope guards (`default_policy`, `policy :allow | :deny`, `allow_hosts`, `deny_extensions`, `deny_substrings`, `max_path_segments`, `allow_path`, `deny_path`, `deny_query`).
* Compiled HTML publication-date extraction rules (`date_from`, `date_from_json`) with optional `:floki` dependency, custom `:date_formats`, and `:allow_future_dates`.
* Compiled per-host tags and custom literal metadata with reverse indexes (`hosts_with_tag/1`, `hosts_with_meta/1`, `hosts_with_meta/2`).
