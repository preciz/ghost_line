defmodule GhostLine.GuardsTest do
  use ExUnit.Case, async: true

  alias GhostLine.Guard

  defmodule ExtraHosts do
    def list, do: ["extra.example.com", "banned-extra.example.com", "*.extra-wild.example.org"]
  end

  defmodule StrictRules do
    use GhostLine,
      match_www: [:guards],
      allow_hosts: {ExtraHosts, :list, []},
      source: """
      global do
        deny_extensions [".jpg", ".png", ".css"]
        deny_substrings ["/print/", "datenschutz"]
        deny_path ~r{/(?:embed|vcard)/?$}i
        deny_query ~r/\\Aical=|secret=1/
        max_path_segments 5
      end

      host "www.allowed.example.com" do
        policy :allow
        deny_path ~r{^/private/}
        deny_query ~r{draft=true}
      end

      host "scoped.example.com" do
        allow_path ~r{^/news/}
        allow_path ~r{^/press/}
        deny_path ~r{^/news/archive/}
        deny_query ~r/page=\\d{3,}/
      end

      host "banned-extra.example.com" do
        policy :deny
      end

      host "restricted.region.example.org" do
        deny_path ~r{^/internal/}
      end

      host "*.region.example.org" do
        policy :allow
        deny_path ~r{^/admin/}
      end

      host "*.sub.region.example.org" do
        policy :deny
      end
      """
  end

  defmodule DefaultAllowRules do
    use GhostLine,
      default_policy: :allow,
      source: """
      global do
        deny_extensions [".png"]
      end

      host "blocked.example.com" do
        policy :deny
      end

      host "filtered.example.com" do
        deny_path ~r{^/admin/}
        deny_query ~r{secret=1}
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
    refute StrictRules.allow_url?("ftp://www.allowed.example.com/file")
  end

  test "matches exact host, www variant, wildcard hierarchy, and deny-only inheritance" do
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

    # Deny-only exact host inherits wildcard policy and denies
    assert StrictRules.allow_url?("https://restricted.region.example.org/news")
    refute StrictRules.allow_url?("https://restricted.region.example.org/internal/doc")
    refute StrictRules.allow_url?("https://restricted.region.example.org/admin/login")

    assert %Guard{
             policy: :allow,
             allow?: true,
             deny_paths: ["^/internal/", "^/admin/"]
           } = StrictRules.host_guard("restricted.region.example.org")

    # Unknown host rejected under default_policy: :deny
    refute StrictRules.allow_url?("https://unknown.example.net/page")
  end

  test "allow_hosts supports exact and wildcard hosts unless denied in rules file" do
    assert StrictRules.allow_url?("https://extra.example.com/any")
    assert StrictRules.allow_url?("https://sub.extra-wild.example.org/any")
    refute StrictRules.allow_url?("https://banned-extra.example.com/any")
  end

  test "exposes host_guard/1, allowed_hosts/0, and wildcard_hosts/0" do
    assert %Guard{policy: :allow, allow?: true, deny_paths: ["^/private/"]} =
             StrictRules.host_guard("allowed.example.com")

    assert %Guard{policy: :scoped, allow?: true, allow_paths: ["^/news/", "^/press/"]} =
             StrictRules.host_guard("scoped.example.com")

    assert %Guard{policy: :deny, allow?: false} =
             StrictRules.host_guard("banned-extra.example.com")

    assert %Guard{policy: :deny, allow?: false} = StrictRules.host_guard("unknown.example.net")
    assert %Guard{policy: :deny, allow?: false} = StrictRules.host_guard(nil)

    assert StrictRules.allowed_hosts() == [
             "extra.example.com",
             "scoped.example.com",
             "www.allowed.example.com"
           ]

    assert StrictRules.wildcard_hosts() == ["*.extra-wild.example.org", "*.region.example.org"]
  end

  test "supports default_policy: :allow including deny-only host rules" do
    assert DefaultAllowRules.allow_url?("https://any-site.example.net/page")
    refute DefaultAllowRules.allow_url?("https://any-site.example.net/logo.png")
    refute DefaultAllowRules.allow_url?("https://blocked.example.com/page")

    assert DefaultAllowRules.allow_url?("https://filtered.example.com/articles/1")
    refute DefaultAllowRules.allow_url?("https://filtered.example.com/admin/settings")
    refute DefaultAllowRules.allow_url?("https://filtered.example.com/articles/1?secret=1")

    assert %Guard{policy: :allow, allow?: true} = DefaultAllowRules.host_guard("any.test")

    assert %Guard{
             policy: :allow,
             allow?: true,
             deny_paths: ["^/admin/"],
             deny_queries: ["secret=1"]
           } = DefaultAllowRules.host_guard("filtered.example.com")
  end
end
