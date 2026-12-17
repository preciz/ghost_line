defmodule GhostLine.HelpersTest do
  use ExUnit.Case, async: true

  alias GhostLine.Date, as: DateHelpers
  alias GhostLine.Guard
  alias GhostLine.URL

  describe "GhostLine.Guard" do
    test "handles nil and empty lists safely" do
      assert Guard.allow_extension?(nil, [".png"])
      assert Guard.allow_extension?("/a.png", [])
      assert Guard.allow_fragments?(nil, ["/print/"])
      assert Guard.allow_fragments?("/print/", [])
      assert Guard.allow_fragments?("/bad%ZZescape", ["/print/"])
      assert Guard.allow_segments?(nil, 2)
      assert Guard.allow_segments?("/a/b/c", nil)
      assert Guard.allow_segments?("/a//b/", 2)
      refute Guard.any_match?(nil, [~r/a/])
      refute Guard.any_match?("a", [])
    end
  end

  describe "GhostLine.URL" do
    test "handles normalization, www variants, wildcards, and query helpers" do
      assert URL.normalize_host("Example.COM") == "example.com"
      assert URL.normalize_host(nil) == nil
      assert URL.www_variant("www.example.com") == "example.com"
      assert URL.www_variant("example.com") == "www.example.com"
      assert URL.wildcard_suffixes("a.b.example.com") == ["b.example.com", "example.com"]
      assert URL.wildcard_suffixes("example.com") == []
      assert URL.filter_query("", fn _ -> false end) == nil
      assert URL.filter_query("a=1", fn _ -> true end) == nil
      assert URL.truncate_query_at(%URI{query: nil}, "&x=") == %URI{query: nil}
      assert URL.truncate_query_at(%URI{query: "a=1"}, "&x=") == %URI{query: "a=1"}
    end
  end

  describe "GhostLine.Date" do
    test "handles head_tree, localized month names, and invalid inputs" do
      assert DateHelpers.head_tree([{"head", [], []}]) == [{"head", [], []}]
      assert DateHelpers.head_tree([{"comment", "x"}, {"head", [], []}]) == [{"head", [], []}]
      assert DateHelpers.head_tree([{"html", [], [{"body", [], []}]}]) == []
      assert DateHelpers.head_tree([]) == []

      months = %{"feb" => 2, "märz" => 3, "mars" => 3}
      assert DateHelpers.parse_month_name("14 Feb 2025", months) == ~D[2025-02-14]
      assert DateHelpers.parse_month_name("Feb. 14, 2025", months) == ~D[2025-02-14]
      assert DateHelpers.parse_month_name("3. März 2025", months) == ~D[2025-03-03]
      assert DateHelpers.parse_month_name("Article 12: 5 mars 2025", months) == ~D[2025-03-05]
      assert DateHelpers.parse_month_name("no date here", months) == nil
      assert DateHelpers.parse_month_name(nil, months) == nil

      assert DateHelpers.parse("2025.02.14", :ymd) == ~D[2025-02-14]
      assert DateHelpers.parse("no date", :dmy) == nil
      assert DateHelpers.parse("no date", :mdy) == nil
      assert DateHelpers.parse("no date", :ymd) == nil
      assert DateHelpers.parse("no date", :iso8601) == nil
      assert DateHelpers.parse(nil, :iso8601) == nil
      assert DateHelpers.parse("2025-02-31", :iso8601) == nil
      assert DateHelpers.parse_iso_date(nil) == nil
      assert DateHelpers.parse_iso_date("not-a-date") == nil
      assert DateHelpers.unique_iso_date(["2025-01-01", "2025-01-01"]) == ~D[2025-01-01]
      assert DateHelpers.unique_iso_date([]) == nil
    end
  end
end
