defmodule GhostLine.Ruleset.Global do
  @moduledoc """
  Global URL cleaning and crawl guard rules.
  """

  @type path_years :: %{min: integer(), max_future_years: non_neg_integer()} | nil

  @type t :: %__MODULE__{
          query_prefixes: [String.t()],
          operations: [term()],
          deny_extensions: [String.t()],
          deny_url_fragments: [String.t()],
          deny_query_prefixes: [String.t()],
          deny_paths: [Regex.t()],
          deny_queries: [Regex.t()],
          max_path_segments: pos_integer() | nil,
          allow_path_years: path_years()
        }

  defstruct query_prefixes: [],
            operations: [],
            deny_extensions: [],
            deny_url_fragments: [],
            deny_query_prefixes: [],
            deny_paths: [],
            deny_queries: [],
            max_path_segments: nil,
            allow_path_years: nil
end

defmodule GhostLine.Ruleset.HostRule do
  @moduledoc """
  Per-host, wildcard, or substring rule group.
  """

  @type kind :: :host | :host_wildcard | :host_contains

  @type t :: %__MODULE__{
          kind: kind(),
          host: String.t(),
          query_prefixes: [String.t()],
          keep: [term()],
          operations: [term()],
          allow_all?: boolean(),
          deny_all?: boolean(),
          allow_paths: [Regex.t()],
          deny_paths: [Regex.t()],
          deny_queries: [Regex.t()],
          date_rules: [map()],
          tags: [atom()],
          meta: %{optional(atom()) => term()}
        }

  defstruct [
    :kind,
    :host,
    query_prefixes: [],
    keep: [],
    operations: [],
    allow_all?: false,
    deny_all?: false,
    allow_paths: [],
    deny_paths: [],
    deny_queries: [],
    date_rules: [],
    tags: [],
    meta: %{}
  ]
end

defmodule GhostLine.Ruleset do
  @moduledoc """
  Parsed and validated rule set produced by `GhostLine.Parser`.
  """

  alias GhostLine.Ruleset.{Global, HostRule}

  @type t :: %__MODULE__{
          files: [String.t()],
          global: Global.t(),
          hosts: %{optional(String.t()) => HostRule.t()},
          wildcards: %{optional(String.t()) => HostRule.t()},
          contains: [HostRule.t()]
        }

  defstruct files: [],
            global: %Global{},
            hosts: %{},
            wildcards: %{},
            contains: []
end
