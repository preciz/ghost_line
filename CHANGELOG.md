# Changelog

## 0.1.0

* Initial release.
* Safe, non-evaluating compile-time DSL for single or multi-file rule definitions.
* Compiled URL cleaning rules (`drop_query_params`, `drop_query_prefixes`, `keep_query_params`, `drop_empty_query_parts`, `rewrite_path`, `truncate_query_at`, `drop_fragment`).
* Compiled global and per-host/wildcard crawl scope guards (`deny_extensions`, `deny_url_fragments`, `deny_query_prefixes`, `max_path_segments`, `allow_path_years`, `allow_all`, `deny_all`, `allow_path`, `deny_path`, `deny_query`).
* Compiled HTML publication-date extraction rules (`date_from`, `date_from_json`, `date_from_script_list`) with optional `:floki` dependency.
* Compiled per-host tags and custom literal metadata with reverse indexes (`hosts_with_tag/1`, `hosts_with_meta/1`, `hosts_with_meta/2`).
