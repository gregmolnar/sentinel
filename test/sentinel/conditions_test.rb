require "test_helper"

class SentinelConditionsTest < ActiveSupport::TestCase
  setup do
    @event = Sentinel::Event.new(
      name: "http.request",
      ip: "10.20.30.40",
      path: "/admin/users.csv",
      status: 403,
      outcome: "failure",
      actor_label: "bob@example.com",
      metadata: {
        "rows" => 50_000,
        "tags" => %w[export sensitive],
        "empty_field" => ""
      }
    )
  end

  test "evaluates all comparison operators" do
    cases = [
      [ { "field" => "status", "operator" => "eq", "value" => "403" }, true ],
      [ { "field" => "status", "operator" => "not_eq", "value" => "200" }, true ],
      [ { "field" => "status", "operator" => "in", "value" => "401, 403" }, true ],
      [ { "field" => "status", "operator" => "not_in", "value" => "200, 201" }, true ],
      [ { "field" => "path", "operator" => "contains", "value" => "ADMIN" }, true ],
      [ { "field" => "path", "operator" => "not_contains", "value" => "public" }, true ],
      [ { "field" => "path", "operator" => "starts_with", "value" => "/admin" }, true ],
      [ { "field" => "path", "operator" => "ends_with", "value" => ".csv" }, true ],
      [ { "field" => "path", "operator" => "matches", "value" => '/admin/.*\.csv$' }, true ],
      [ { "field" => "path", "operator" => "not_matches", "value" => "wp-login" }, true ],
      [ { "field" => "metadata.rows", "operator" => "gt", "value" => "10000" }, true ],
      [ { "field" => "metadata.rows", "operator" => "gte", "value" => "50000" }, true ],
      [ { "field" => "metadata.rows", "operator" => "lt", "value" => "60000" }, true ],
      [ { "field" => "metadata.rows", "operator" => "lte", "value" => "50000" }, true ],
      [ { "field" => "actor_label", "operator" => "exists" }, true ],
      [ { "field" => "metadata.empty_field", "operator" => "not_exists" }, true ],
      [ { "field" => "ip", "operator" => "cidr", "value" => "10.0.0.0/8" }, true ],
      [ { "field" => "ip", "operator" => "not_cidr", "value" => "192.168.0.0/16" }, true ],
      [ { "field" => "metadata.tags", "operator" => "contains", "value" => "sensitive" }, true ],
      [ { "field" => "status", "operator" => "gt", "value" => "500" }, false ]
    ]

    cases.each do |condition, expected|
      assert_equal expected, Sentinel::Conditions.match?(condition, @event), "failed for #{condition.inspect}"
    end
  end

  test "evaluates nested all, any, and none groups" do
    tree = {
      "match" => "all",
      "conditions" => [
        { "field" => "outcome", "operator" => "eq", "value" => "failure" },
        {
          "match" => "any",
          "conditions" => [
            { "field" => "status", "operator" => "eq", "value" => "401" },
            { "field" => "status", "operator" => "eq", "value" => "403" }
          ]
        },
        {
          "match" => "none",
          "conditions" => [
            { "field" => "ip", "operator" => "cidr", "value" => "192.168.0.0/16" }
          ]
        }
      ]
    }

    assert Sentinel::Conditions.match?(tree, @event)

    explanation = Sentinel::Conditions.explain(tree, @event)
    assert explanation[:result]
    assert_equal 3, explanation[:children].size
    assert_equal true, explanation[:children][1][:result]
  end

  test "validates condition trees" do
    assert_empty Sentinel::Conditions.validate({ "match" => "all", "conditions" => [ { "field" => "status", "operator" => "eq", "value" => "500" } ] })

    errors = Sentinel::Conditions.validate({
      "match" => "bogus",
      "conditions" => [
        { "field" => "", "operator" => "eq", "value" => "1" },
        { "field" => "path", "operator" => "unknown_op", "value" => "1" },
        { "field" => "path", "operator" => "matches", "value" => "[unclosed" },
        { "field" => "ip", "operator" => "cidr", "value" => "not-an-ip" },
        { "field" => "status", "operator" => "eq", "value" => "" }
      ]
    })

    assert_equal 6, errors.size
  end
end
