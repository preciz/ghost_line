defmodule GhostLine.MetadataTest do
  use ExUnit.Case, async: true

  defmodule MetaRules do
    use GhostLine,
      match_www: [:tags, :meta],
      source: """
      host "www.paper.example.com" do
        tags [:news, :crawl_html]
        meta :monitored_paths, ["/local/", "/economy/"]
        meta :exclude_teaser, true
      end

      host "city.example.de" do
        tag :municipality
        meta :rate_limit_ms, 2_500
      end

      host "only-clean.region.example.org" do
        drop_query_params ["ref"]
      end

      host "*.region.example.org" do
        tag :municipality
        meta :exclude_teaser, true
      end
      """
  end

  test "reads tags and reverse tag index" do
    assert MetaRules.tags("www.paper.example.com") == [:news, :crawl_html]
    assert MetaRules.tags("paper.example.com") == [:news, :crawl_html]
    assert MetaRules.tagged?("PAPER.EXAMPLE.COM", :news)
    refute MetaRules.tagged?("paper.example.com", :municipality)
    assert MetaRules.tags(nil) == []
    refute MetaRules.tagged?(nil, :news)

    assert MetaRules.hosts_with_tag(:news) == ["www.paper.example.com"]
    assert MetaRules.hosts_with_tag(:municipality) == ["city.example.de"]
    assert MetaRules.hosts_with_tag(:unknown) == []
  end

  test "reads meta values, defaults, and reverse meta indexes" do
    assert MetaRules.meta("paper.example.com") == %{
             monitored_paths: ["/local/", "/economy/"],
             exclude_teaser: true
           }

    assert MetaRules.meta("paper.example.com", :exclude_teaser) == true
    assert MetaRules.meta("paper.example.com", :missing, :fallback) == :fallback
    assert MetaRules.meta(nil) == %{}
    assert MetaRules.meta(nil, :exclude_teaser, false) == false

    assert MetaRules.hosts_with_meta(:exclude_teaser) == ["www.paper.example.com"]
    assert MetaRules.hosts_with_meta(:exclude_teaser, true) == ["www.paper.example.com"]
    assert MetaRules.hosts_with_meta(:exclude_teaser, false) == []
    assert MetaRules.hosts_with_meta(:missing) == []
  end

  test "inherits wildcard tags and meta even when exact host defines rules in another section" do
    assert MetaRules.tagged?("only-clean.region.example.org", :municipality)
    assert MetaRules.meta("only-clean.region.example.org", :exclude_teaser) == true
    assert MetaRules.tagged?("other.region.example.org", :municipality)
  end

  test "validates compile-time options" do
    assert_raise ArgumentError, ~r/unknown GhostLine options/, fn ->
      defmodule BadOpt do
        use GhostLine, source: "", bogus: true
      end
    end

    assert_raise ArgumentError, ~r/match_www/, fn ->
      defmodule BadWww do
        use GhostLine, source: "", match_www: [:bogus]
      end
    end

    assert_raise ArgumentError, ~r/default_policy must be :allow or :deny/, fn ->
      defmodule BadPolicy do
        use GhostLine, source: "", default_policy: :maybe
      end
    end

    assert_raise ArgumentError, ~r/allow_future_dates must be a boolean/, fn ->
      defmodule BadFuture do
        use GhostLine, source: "", allow_future_dates: :yes
      end
    end

    assert_raise ArgumentError, ~r/min_date_year must be an integer/, fn ->
      defmodule BadYear do
        use GhostLine, source: "", min_date_year: "1990"
      end
    end

    assert_raise ArgumentError, ~r/requires either :rules or :source/, fn ->
      defmodule MissingSource do
        use GhostLine, []
      end
    end
  end
end
