defmodule GhostLine.ParserTest do
  use ExUnit.Case, async: true

  alias GhostLine.Parser
  alias GhostLine.Ruleset

  describe "parse_string!/3 and parse_files!/2" do
    test "parses combined global, host, wildcard, and contains rules" do
      source = """
      global do
        drop_query_params ["a"]
        drop_query_prefixes ["utm_"]
        drop_empty_query_parts()
        drop_fragment()
        rewrite_path ~r/;jsessionid=[A-Z0-9]+/, ""
        deny_extensions [".JPG", ".png"]
        deny_url_fragments ["/Print/"]
        deny_query_prefixes ["ical="]
        deny_path ~r{/embed/?$}i
        deny_query "secret=1"
        max_path_segments 12
        allow_path_years min: 1995, max_future_years: 2
      end

      host ["a.example.com", "b.example.com"] do
        allow_all()
        tags [:news, :crawl_html]
        meta :priority, 10
      end

      host_wildcard "*.example.org" do
        allow_path ~r{^/news/}
        deny_path "/news/old/"
        deny_query ~r/page=\\d{3,}/
        tag :municipality
        meta :nested, %{ok: true, neg: -5, pair: {:a, 1}, triple: {:x, 2, 3.5}, list: [1, nil]}
      end

      host_contains "tracker.example" do
        drop_query_params ["trk"]
        truncate_query_at "&stop="
      end
      """

      %Ruleset{} = ruleset = Parser.parse_string!(source, "test.exs")

      assert ruleset.global.query_prefixes == ["a=", "utm_", ""]
      assert ruleset.global.deny_extensions == [".jpg", ".png"]
      assert ruleset.global.deny_url_fragments == ["/print/"]
      assert ruleset.global.deny_query_prefixes == ["ical="]
      assert length(ruleset.global.deny_paths) == 1
      assert length(ruleset.global.deny_queries) == 1
      assert ruleset.global.max_path_segments == 12
      assert ruleset.global.allow_path_years == %{min: 1995, max_future_years: 2}

      assert Map.has_key?(ruleset.hosts, "a.example.com")
      assert Map.has_key?(ruleset.hosts, "b.example.com")
      assert ruleset.hosts["a.example.com"].allow_all?
      assert ruleset.hosts["a.example.com"].tags == [:news, :crawl_html]
      assert ruleset.hosts["a.example.com"].meta == %{priority: 10}

      wildcard = ruleset.wildcards["example.org"]
      assert wildcard.tags == [:municipality]

      assert wildcard.meta.nested == %{
               ok: true,
               neg: -5,
               pair: {:a, 1},
               triple: {:x, 2, 3.5},
               list: [1, nil]
             }

      assert [%{host: "tracker.example"}] = ruleset.contains
    end

    test "merges multiple files cleanly for the same host, wildcard, global, and contains" do
      tmp = System.tmp_dir!()
      id = System.unique_integer([:positive])
      file1 = Path.join(tmp, "gl_merge_1_#{id}.exs")
      file2 = Path.join(tmp, "gl_merge_2_#{id}.exs")

      on_exit(fn ->
        File.rm(file1)
        File.rm(file2)
      end)

      File.write!(file1, """
      global do
        drop_query_prefixes ["utm_"]
      end

      host "example.com" do
        drop_query_params ["ref"]
        tag :news
      end

      host_wildcard "*.example.org" do
        allow_all()
      end

      host_contains "shop.example" do
        drop_query_params ["a"]
      end
      """)

      File.write!(file2, """
      global do
        deny_extensions [".png"]
      end

      host "example.com" do
        allow_all()
        tag :crawl_html
        meta :rate_ms, 500
      end

      host_wildcard "*.example.org" do
        tag :municipality
      end

      host_contains "shop.example" do
        drop_query_params ["b"]
      end
      """)

      ruleset = Parser.parse_files!([file1, file2])

      assert ruleset.global.query_prefixes == ["utm_"]
      assert ruleset.global.deny_extensions == [".png"]

      host = ruleset.hosts["example.com"]
      assert host.query_prefixes == ["ref="]
      assert host.allow_all?
      assert host.tags == [:news, :crawl_html]
      assert host.meta == %{rate_ms: 500}

      wildcard = ruleset.wildcards["example.org"]
      assert wildcard.allow_all?
      assert wildcard.tags == [:municipality]

      assert [%{host: "shop.example", query_prefixes: ["a=", "b="]}] = ruleset.contains
    end

    test "applies extra_allowed_hosts without overriding deny_all or allow_paths" do
      source = """
      host "banned.example.com" do
        deny_all()
      end

      host "scoped.example.com" do
        allow_path ~r{^/docs/}
      end

      host "tagged.example.com" do
        tag :news
      end
      """

      ruleset =
        Parser.parse_string!(source, "test.exs",
          extra_allowed_hosts: [
            "Fresh.Example.com",
            "banned.example.com",
            "scoped.example.com",
            "tagged.example.com"
          ]
        )

      assert ruleset.hosts["fresh.example.com"].allow_all?
      assert ruleset.hosts["banned.example.com"].deny_all?
      refute ruleset.hosts["banned.example.com"].allow_all?
      refute ruleset.hosts["scoped.example.com"].allow_all?
      assert ruleset.hosts["tagged.example.com"].allow_all?
      assert ruleset.hosts["tagged.example.com"].tags == [:news]
    end
  end

  describe "validation errors" do
    test "rejects duplicate host in same file" do
      source = """
      host "example.com" do
        allow_all()
      end

      host "example.com" do
        tag :news
      end
      """

      assert_raise CompileError, ~r/duplicate host "example.com"/, fn ->
        Parser.parse_string!(source, "dup.exs")
      end
    end

    test "rejects duplicate global in same file" do
      source = """
      global do
        deny_extensions [".jpg"]
      end

      global do
        deny_extensions [".png"]
      end
      """

      assert_raise CompileError, ~r/duplicate global group/, fn ->
        Parser.parse_string!(source, "dup_global.exs")
      end
    end

    test "rejects allow_all and deny_all on the same host" do
      source = """
      host "example.com" do
        allow_all()
        deny_all()
      end
      """

      assert_raise CompileError, ~r/cannot declare both allow_all and deny_all/, fn ->
        Parser.parse_string!(source, "conflict.exs")
      end
    end

    test "rejects duplicate meta key" do
      source = """
      host "example.com" do
        meta :k, 1
        meta :k, 2
      end
      """

      assert_raise CompileError, ~r/duplicate meta key :k/, fn ->
        Parser.parse_string!(source, "dup_meta.exs")
      end
    end

    test "rejects non-literal code evaluation in meta" do
      source = """
      host "example.com" do
        meta :evil, System.cmd("id", [])
      end
      """

      assert_raise CompileError, ~r/meta values must be literal Elixir data/, fn ->
        Parser.parse_string!(source, "evil.exs")
      end
    end

    test "rejects invalid host, wildcard, and host_contains names" do
      assert_raise CompileError, ~r/host expects a lowercase literal host/, fn ->
        Parser.parse_string!("host \"Example.com\" do\n allow_all()\nend")
      end

      assert_raise CompileError, ~r/host_wildcard expects/, fn ->
        Parser.parse_string!("host_wildcard \"*.localhost\" do\n allow_all()\nend")
      end

      assert_raise CompileError, ~r/host_contains expects/, fn ->
        Parser.parse_string!("host_contains \"bad/host\" do\n drop_fragment()\nend")
      end
    end

    test "rejects invalid rules, regexes, options, and date rules" do
      assert_raise CompileError, ~r/invalid global rule/, fn ->
        Parser.parse_string!("global do\n allow_all()\nend")
      end

      assert_raise CompileError, ~r/invalid rule/, fn ->
        Parser.parse_string!("host \"a.com\" do\n nope()\nend")
      end

      assert_raise CompileError, ~r/invalid rewrite_path regex/, fn ->
        Parser.parse_string!(~s(host "a.com" do\n rewrite_path ~r/[unclosed/, "" \nend))
      end

      assert_raise CompileError, ~r/invalid allow_path regex/, fn ->
        Parser.parse_string!(~s(host "a.com" do\n allow_path "[unclosed" \nend))
      end

      assert_raise CompileError, ~r/max_path_segments expects/, fn ->
        Parser.parse_string!("global do\n max_path_segments 0\nend")
      end

      assert_raise CompileError, ~r/allow_path_years expects/, fn ->
        Parser.parse_string!(~s(global do\n allow_path_years min: "bad"\nend))
      end

      assert_raise CompileError, ~r/tag expects a literal atom/, fn ->
        Parser.parse_string!(~s(host "a.com" do\n tag "news"\nend))
      end

      assert_raise CompileError, ~r/tags expects/, fn ->
        Parser.parse_string!("host \"a.com\" do\n tags []\nend")
      end

      assert_raise CompileError, ~r/path_pattern requires a named id capture/, fn ->
        Parser.parse_string!("""
        host "a.com" do
          date_from_json "script", object_path: [], id_field: "id", date_field: "date", path_pattern: "^/a/(\\d+)$"
        end
        """)
      end

      assert_raise CompileError, ~r/date_from requires format/, fn ->
        Parser.parse_string!("""
        host "a.com" do
          date_from "time", format: :unknown
        end
        """)
      end

      assert_raise CompileError, ~r/id_prefix requires id_field/, fn ->
        Parser.parse_string!("""
        host "a.com" do
          date_from_json "script", object_path: [], date_field: "d", id_prefix: "x"
        end
        """)
      end

      assert_raise CompileError, ~r/path_prefix must start with/, fn ->
        Parser.parse_string!("""
        host "a.com" do
          date_from "time", format: :iso8601, path_prefix: "news/"
        end
        """)
      end

      assert_raise CompileError,
                   ~r/expected a global, host, host_wildcard, or host_contains/,
                   fn ->
                     Parser.parse_string!("other \"a.com\" do\n allow_all()\nend")
                   end
    end

    test "validates option arguments" do
      assert_raise ArgumentError, ~r/requires at least one rules file/, fn ->
        Parser.parse_files!([])
      end

      assert_raise ArgumentError, ~r/date_formats/, fn ->
        Parser.parse_string!("", "test.exs", date_formats: :invalid)
      end

      assert_raise ArgumentError, ~r/extra_allowed_hosts/, fn ->
        Parser.parse_string!("", "test.exs", extra_allowed_hosts: :invalid)
      end
    end
  end
end
