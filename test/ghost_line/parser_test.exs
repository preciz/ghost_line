defmodule GhostLine.ParserTest do
  use ExUnit.Case, async: true

  alias GhostLine.Parser
  alias GhostLine.Ruleset

  describe "parse_string!/3 and parse_files!/2" do
    test "parses combined global, exact host, and wildcard host rules" do
      source = """
      global do
        drop_query_params ["a"]
        drop_query_prefixes ["utm_"]
        drop_empty_query_params()
        drop_fragment()
        rewrite_path ~r/;jsessionid=[A-Z0-9]+/, ""
        deny_extensions [".JPG", ".png"]
        deny_substrings ["/Print/"]
        deny_path ~r{/embed/?$}i
        deny_query ~r/secret=1/
        max_path_segments 12
      end

      host ["a.example.com", "b.example.com", "*.shared.example.org"] do
        policy :allow
        tags [:news, :crawl_html]
        meta :priority, 10
      end

      host "*.example.org" do
        allow_path ~r{^/news/}
        deny_path ~r{/news/old/}
        deny_query ~r/page=\\d{3,}/
        tag :municipality
        meta :nested, %{ok: true, neg: -5, pair: {:a, 1}, triple: {:x, 2, 3.5}, list: [1, nil]}
      end
      """

      %Ruleset{} = ruleset = Parser.parse_string!(source, "test.exs")

      assert ruleset.global.query_matchers == [{:param, "a"}, {:prefix, "utm_"}, :empty]
      assert ruleset.global.deny_extensions == [".jpg", ".png"]
      assert ruleset.global.deny_substrings == ["/print/"]
      assert length(ruleset.global.deny_paths) == 1
      assert length(ruleset.global.deny_queries) == 1
      assert ruleset.global.max_path_segments == 12

      assert Map.has_key?(ruleset.hosts, "a.example.com")
      assert Map.has_key?(ruleset.hosts, "b.example.com")
      assert ruleset.hosts["a.example.com"].policy == :allow
      assert ruleset.hosts["a.example.com"].tags == [:news, :crawl_html]
      assert ruleset.hosts["a.example.com"].meta == %{priority: 10}
      assert ruleset.wildcards["shared.example.org"].policy == :allow

      wildcard = ruleset.wildcards["example.org"]
      assert wildcard.tags == [:municipality]

      assert wildcard.meta.nested == %{
               ok: true,
               neg: -5,
               pair: {:a, 1},
               triple: {:x, 2, 3.5},
               list: [1, nil]
             }
    end

    test "merges multiple files cleanly for the same host, wildcard, and global" do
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

      host "*.example.org" do
        policy :allow
      end
      """)

      File.write!(file2, """
      global do
        deny_extensions [".png"]
      end

      host "example.com" do
        policy :allow
        tag :crawl_html
        meta :rate_ms, 500
      end

      host "*.example.org" do
        tag :municipality
      end
      """)

      ruleset = Parser.parse_files!([file1, file2])

      assert ruleset.global.query_matchers == [{:prefix, "utm_"}]
      assert ruleset.global.deny_extensions == [".png"]

      host = ruleset.hosts["example.com"]
      assert host.query_matchers == [{:param, "ref"}]
      assert host.policy == :allow
      assert host.tags == [:news, :crawl_html]
      assert host.meta == %{rate_ms: 500}

      wildcard = ruleset.wildcards["example.org"]
      assert wildcard.policy == :allow
      assert wildcard.tags == [:municipality]
    end

    test "applies allow_hosts (exact and wildcard) without overriding policy :deny or allow_paths" do
      source = """
      host "banned.example.com" do
        policy :deny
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
          allow_hosts: [
            "Fresh.Example.com",
            "*.Wild.Example.org",
            "banned.example.com",
            "scoped.example.com",
            "tagged.example.com"
          ]
        )

      assert ruleset.hosts["fresh.example.com"].policy == :allow
      assert ruleset.wildcards["wild.example.org"].policy == :allow
      assert ruleset.hosts["banned.example.com"].policy == :deny
      assert ruleset.hosts["scoped.example.com"].policy == nil
      assert ruleset.hosts["tagged.example.com"].policy == :allow
      assert ruleset.hosts["tagged.example.com"].tags == [:news]
    end
  end

  describe "validation errors" do
    test "rejects duplicate host or wildcard in same file" do
      source = """
      host "example.com" do
        policy :allow
      end

      host "example.com" do
        tag :news
      end
      """

      assert_raise CompileError, ~r/duplicate host "example.com"/, fn ->
        Parser.parse_string!(source, "dup.exs")
      end

      wildcard_dup = """
      host "*.example.org" do
        policy :allow
      end

      host "*.example.org" do
        tag :news
      end
      """

      assert_raise CompileError, ~r/duplicate host "\*\.example\.org"/, fn ->
        Parser.parse_string!(wildcard_dup, "dup_wild.exs")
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

    test "rejects conflicting policies on the same host" do
      source = """
      host "example.com" do
        policy :allow
        policy :deny
      end
      """

      assert_raise CompileError, ~r/conflicting policies/, fn ->
        Parser.parse_string!(source, "conflict.exs")
      end

      assert_raise CompileError, ~r/policy expects :allow or :deny/, fn ->
        Parser.parse_string!("host \"example.com\" do\n policy :maybe\nend")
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

    test "rejects invalid host and wildcard names" do
      assert_raise CompileError, ~r/host expects a lowercase literal host/, fn ->
        Parser.parse_string!("host \"Example.com\" do\n policy :allow\nend")
      end

      assert_raise CompileError, ~r/host expects a lowercase literal host/, fn ->
        Parser.parse_string!("host \"*.localhost\" do\n policy :allow\nend")
      end
    end

    test "requires ~r sigil for all regex rules and rejects empty or invalid regexes" do
      assert_raise CompileError, ~r/allow_path expects a non-empty literal ~r regex/, fn ->
        Parser.parse_string!(~s(host "a.com" do\n allow_path "^/news/"\nend))
      end

      assert_raise CompileError, ~r/deny_path expects a non-empty literal ~r regex/, fn ->
        Parser.parse_string!(~s(host "a.com" do\n deny_path ~r//\nend))
      end

      assert_raise CompileError, ~r/invalid rewrite_path regex/, fn ->
        Parser.parse_string!(~s(host "a.com" do\n rewrite_path ~r/[unclosed/, "" \nend))
      end

      assert_raise CompileError, ~r/invalid allow_path regex/, fn ->
        Parser.parse_string!(~s(host "a.com" do\n allow_path ~r/[unclosed/ \nend))
      end

      assert_raise CompileError, ~r/path_pattern expects a non-empty literal ~r regex/, fn ->
        Parser.parse_string!("""
        host "a.com" do
          date_from "time", format: :iso8601, path_pattern: "^/news/"
        end
        """)
      end
    end

    test "rejects invalid rules, options, and date rules" do
      assert_raise CompileError, ~r/invalid global rule/, fn ->
        Parser.parse_string!("global do\n policy :allow\nend")
      end

      assert_raise CompileError, ~r/invalid rule/, fn ->
        Parser.parse_string!("host \"a.com\" do\n nope()\nend")
      end

      assert_raise CompileError, ~r/max_path_segments expects/, fn ->
        Parser.parse_string!("global do\n max_path_segments 0\nend")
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
          date_from_json "script", object_path: [], id_field: "id", date_field: "date", path_pattern: ~r{^/a/(\\d+)$}
        end
        """)
      end

      assert_raise CompileError, ~r/date rule requires format/, fn ->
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

      assert_raise CompileError, ~r/expected a global or host rule group/, fn ->
        Parser.parse_string!("other \"a.com\" do\n policy :allow\nend")
      end
    end

    test "validates option arguments" do
      assert_raise ArgumentError, ~r/requires at least one rules file/, fn ->
        Parser.parse_files!([])
      end

      assert_raise ArgumentError, ~r/date_formats/, fn ->
        Parser.parse_string!("", "test.exs", date_formats: :invalid)
      end

      assert_raise ArgumentError, ~r/allow_hosts/, fn ->
        Parser.parse_string!("", "test.exs", allow_hosts: :invalid)
      end

      assert_raise ArgumentError, ~r/allow_hosts must contain only valid host/, fn ->
        Parser.parse_string!("", "test.exs", allow_hosts: ["bad host/path"])
      end
    end
  end
end
