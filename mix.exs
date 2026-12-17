defmodule GhostLine.MixProject do
  use Mix.Project

  @version "0.1.0"
  @source_url "https://github.com/preciz/ghost_line"

  def project do
    [
      app: :ghost_line,
      version: @version,
      elixir: "~> 1.18",
      elixirc_options: [check_cwd: false],
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      aliases: aliases(),
      test_coverage: [
        summary: [threshold: 90]
      ],
      name: "GhostLine",
      description: description(),
      source_url: @source_url,
      homepage_url: @source_url,
      package: package(),
      docs: docs()
    ]
  end

  def cli do
    [preferred_envs: [ci: :test]]
  end

  def application do
    [
      extra_applications: [:logger]
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp description do
    "Compile-time declarative DSL for crawler URL cleaning, crawl scope guards, HTML publication-date extraction, and host tags and metadata."
  end

  defp package do
    [
      name: "ghost_line",
      maintainers: ["Barna Kovacs"],
      licenses: ["MIT"],
      files: ~w(lib mix.exs README.md LICENSE CHANGELOG.md),
      links: %{
        "GitHub" => @source_url,
        "Changelog" => "#{@source_url}/blob/main/CHANGELOG.md"
      }
    ]
  end

  defp docs do
    [
      main: "GhostLine",
      source_ref: "v#{@version}",
      source_url: @source_url,
      extras: ["README.md", "CHANGELOG.md", "LICENSE"],
      groups_for_modules: [
        "Core API": [
          GhostLine,
          GhostLine.Guard,
          GhostLine.Ruleset,
          GhostLine.Ruleset.Global,
          GhostLine.Ruleset.HostRule
        ],
        "Runtime Helpers": [
          GhostLine.URL,
          GhostLine.Date,
          GhostLine.Date.JSON,
          GhostLine.Date.ScriptList
        ],
        Compiler: [
          GhostLine.Parser,
          GhostLine.Compiler,
          GhostLine.Compiler.RegexTable,
          GhostLine.Compiler.URLCleaner,
          GhostLine.Compiler.Guards,
          GhostLine.Compiler.DateExtractor,
          GhostLine.Compiler.Metadata
        ]
      ]
    ]
  end

  defp deps do
    [
      {:floki, "~> 0.37", optional: true},
      {:ex_doc, "~> 0.40", only: :dev, runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:stream_data, "~> 1.2", only: :test}
    ]
  end

  defp aliases do
    [
      ci: [
        "format --check-formatted",
        "compile --warnings-as-errors",
        "credo --strict",
        "test --cover"
      ]
    ]
  end
end
