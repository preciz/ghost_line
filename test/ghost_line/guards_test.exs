defmodule GhostLine.GuardsTest do
  use ExUnit.Case, async: true

  alias GhostLine.Guard

  defmodule ExtraHosts do
    def list, do: ["extra.example.com", "banned-extra.example.com"]
  end

  defmodule StrictRules do
    use GhostLine,
      match_www: [:guards],
      extra_allowed_hosts: {ExtraHosts, :list, []},
      source: """
      global do
        deny_extensions [".jpg", ".png", ".css"]
        deny_url_fragments ["/print/", "datenschutz"]
        deny_query_prefixes ["ical="]
        deny_path ~r{/(?:embed|vcard)/?$}i
        deny_query ~r{secret=1}
        max_path_segments 5
        allow_path_years min: 1990, max_future_years: 1
      end

      host "www.allowed.example.com" do
        allow_all()
        deny_path ~r{^/private/}
        deny_query ~r{draft=true}
      end

      host "scoped.example.com" do
        allow_path ~r{^/news/}
        allow_path "^/press/"
        deny_path ~r{^/news/archive/}
        deny_query ~r/page=\\d{3,}/
      end

      host "banned-extra.example.com" do
        deny_all()
      end

      host_wildcard "*.region.example.org" do
        allow_all()
        deny_path ~r{^/admin/}
      end

      host_wildcard "*.sub.region.example.org" do
        deny_all()
      end
      """
  end

  defmodule DefaultAllowRules do
    use GhostLine,
      default_allow: true,
      source: """
      global do
        deny_extensions [".png"]
      end

      host "blocked.example.com" do
        deny_all()
      end
      """
  end

  test "enforces global filters" do
    assert StrictRules.allow_url?("https://www.allowed.example.com/2025/article")
    refute StrictRules.allow_url?("https://www.allowed.example.com/photo.JPG")
    refute StrictRules.allow_url?("https://www.allowed.example.com/news/print/1")
    refute StrictRules.allow_url?("https://www.allowed.example.com/%2Fprint%2F1")
    refute StrictRules.allow_url?("https://www.allowed.example.com/a?x=Datenschutz")
    refute StrictRules.allow_url?("https://www.allowed.example.com/cal?ical=1")
    refute StrictRules.allow_url?("https://www.allowed.example.com/video/embed/")
    refute StrictRules.allow_url?("https://www.allowed.example.com/page?secret=1")
    refute StrictRules.allow_url?("https://www.allowed.example.com/1/2/3/4/5/6")
    refute StrictRules.allow_url?("https://www.allowed.example.com/1985/old")
    refute StrictRules.allow_url?("https://www.allowed.example.com/2099/future")
    refute StrictRules.allow_url?("ftp://www.allowed.example.com/file")
  end

  test "matches exact host, www variant, and wildcard hierarchy" do
    # Exact and www variant
    assert StrictRules.allow_url?("https://allowed.example.com/ok")
    refute StrictRules.allow_url?("https://allowed.example.com/private/x")
    refute StrictRules.allow_url?("https://www.allowed.example.com/ok?draft=true")

    # Scoped host (allow_path + deny_path + deny_query)
    assert StrictRules.allow_url?("https://scoped.example.com/news/item")
    assert StrictRules.allow_url?("https://scoped.example.com/press/1")
    refute StrictRules.allow_url?("https://scoped.example.com/about")
    refute StrictRules.allow_url?("https://scoped.example.com/news/archive/1")
    refute StrictRules.allow_url?("https://scoped.example.com/news/item?page=100")

    # Wildcard and more-specific wildcard override
    assert StrictRules.allow_url?("https://town.region.example.org/news")
    refute StrictRules.allow_url?("https://town.region.example.org/admin/login")
    refute StrictRules.allow_url?("https://a.sub.region.example.org/news")

    # Unknown host rejected under default_allow: false
    refute StrictRules.allow_url?("https://unknown.example.net/page")
  end

  test "extra_allowed_hosts are allowed unless denied in rules file" do
    assert StrictRules.allow_url?("https://extra.example.com/any")
    refute StrictRules.allow_url?("https://banned-extra.example.com/any")
  end

  test "exposes host_guard/1, allowed_hosts/0, and wildcard_hosts/0" do
    assert %Guard{allow?: true, allow_all?: true, deny_paths: ["^/private/"]} =
             StrictRules.host_guard("allowed.example.com")

    assert %Guard{allow?: false, deny_all?: true} =
             StrictRules.host_guard("banned-extra.example.com")

    assert %Guard{allow?: false} = StrictRules.host_guard("unknown.example.net")
    assert %Guard{allow?: false} = StrictRules.host_guard(nil)

    assert StrictRules.allowed_hosts() == [
             "extra.example.com",
             "scoped.example.com",
             "www.allowed.example.com"
           ]

    assert StrictRules.wildcard_hosts() == ["*.region.example.org"]
  end

  test "supports default_allow: true" do
    assert DefaultAllowRules.allow_url?("https://any-site.example.net/page")
    refute DefaultAllowRules.allow_url?("https://any-site.example.net/logo.png")
    refute DefaultAllowRules.allow_url?("https://blocked.example.com/page")
    assert %Guard{allow?: true, allow_all?: true} = DefaultAllowRules.host_guard("any.test")
  end
end
