defmodule GhostLine.Ruleset.Global do
  @moduledoc """
  Global URL cleaning and crawl guard rules.
  """

  @type query_matcher :: :empty | {:param, String.t()} | {:prefix, String.t()}

  @type t :: %__MODULE__{
          query_matchers: [query_matcher()],
          operations: [term()],
          deny_extensions: [String.t()],
          deny_substrings: [String.t()],
          deny_paths: [Regex.t()],
          deny_queries: [Regex.t()],
          max_path_segments: pos_integer() | nil
        }

  defstruct query_matchers: [],
            operations: [],
            deny_extensions: [],
            deny_substrings: [],
            deny_paths: [],
            deny_queries: [],
            max_path_segments: nil
end

defmodule GhostLine.Ruleset.HostRule do
  @moduledoc """
  Per-host or wildcard rule group.
  """

  @type kind :: :host | :host_wildcard
  @type policy :: :allow | :deny | nil
  @type query_matcher :: GhostLine.Ruleset.Global.query_matcher()

  @type t :: %__MODULE__{
          kind: kind(),
          host: String.t(),
          query_matchers: [query_matcher()],
          preserve: [term()],
          operations: [term()],
          policy: policy(),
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
    query_matchers: [],
    preserve: [],
    operations: [],
    policy: nil,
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
          wildcards: %{optional(String.t()) => HostRule.t()}
        }

  defstruct files: [],
            global: %Global{},
            hosts: %{},
            wildcards: %{}
end
