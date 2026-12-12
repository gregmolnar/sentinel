require "test_helper"

class SigmaExporterTest < ActiveSupport::TestCase
  test "exports a rule with conditions, timeframe, and aggregation and round-trips through SigmaImporter" do
    rule = Sentinel::Rule.create!(
      name: "Elevated 403s from one host",
      description: "Repeated forbidden responses from one IP.",
      severity: "high",
      event_name: "http.request",
      conditions: {
        "match" => "all",
        "conditions" => [
          { "field" => "http_method", "operator" => "eq", "value" => "GET" },
          { "field" => "status", "operator" => "in", "value" => "401,403" },
          { "field" => "path", "operator" => "starts_with", "value" => "/admin" }
        ]
      },
      threshold: 25,
      window_seconds: 300,
      group_by: "ip",
      enabled: true
    )

    yaml = Sentinel::SigmaExporter.export(rule)
    parsed = YAML.safe_load(yaml)

    assert_equal "Elevated 403s from one host", parsed["title"]
    assert_equal "high", parsed["level"]
    assert_equal "stable", parsed["status"]
    assert_equal({ "category" => "webserver" }, parsed["logsource"])
    assert_equal "5m", parsed.dig("detection", "timeframe")
    assert_equal "selection | count() by c-ip >= 25", parsed.dig("detection", "condition")
    assert_equal "GET", parsed.dig("detection", "selection", "cs-method")
    assert_equal [ 401, 403 ], parsed.dig("detection", "selection", "sc-status")
    assert_equal "/admin", parsed.dig("detection", "selection", "cs-uri-stem|startswith")

    # Round-trip back through SigmaImporter with zero warnings
    entries = Sentinel::SigmaImporter.parse(yaml)
    assert_equal 1, entries.size
    entry = entries.first
    assert_empty entry.warnings

    imported = entry.rule
    assert_equal "Elevated 403s from one host", imported.name
    assert_equal "high", imported.severity
    assert_equal "http.request", imported.event_name
    assert_equal 25, imported.threshold
    assert_equal 300, imported.window_seconds
    assert_equal "ip", imported.group_by

    matching_event = Sentinel::Event.new(name: "http.request", http_method: "GET", status: 403, path: "/admin/users", ip: "1.2.3.4")
    non_matching_event = Sentinel::Event.new(name: "http.request", http_method: "GET", status: 200, path: "/admin/users", ip: "1.2.3.4")
    assert imported.matches?(matching_event)
    refute imported.matches?(non_matching_event)
  end

  test "exports empty conditions, nested groups, negated operators, and regex/cidr" do
    empty_rule = Sentinel::Rule.new(
      name: "High request volume",
      severity: "medium",
      event_name: "http.request",
      conditions: { "match" => "all", "conditions" => [] },
      threshold: 150,
      window_seconds: 60,
      group_by: "ip"
    )
    yaml = Sentinel::SigmaExporter.export(empty_rule)
    entries = Sentinel::SigmaImporter.parse(yaml)
    assert_empty entries.first.warnings
    assert_equal 150, entries.first.rule.threshold
    assert_equal 60, entries.first.rule.window_seconds
    assert_equal "ip", entries.first.rule.group_by

    complex_rule = Sentinel::Rule.new(
      name: "Complex rule",
      severity: "critical",
      event_name: "http.request",
      conditions: {
        "match" => "all",
        "conditions" => [
          { "field" => "path", "operator" => "matches", "value" => "\\.env" },
          { "field" => "ip", "operator" => "not_cidr", "value" => "10.0.0.0/8" },
          {
            "match" => "none",
            "conditions" => [
              { "field" => "user_agent", "operator" => "contains", "value" => "Googlebot" }
            ]
          }
        ]
      },
      threshold: 1,
      window_seconds: 60
    )

    complex_yaml = Sentinel::SigmaExporter.export(complex_rule)
    reimported = Sentinel::SigmaImporter.parse(complex_yaml).first
    assert_empty reimported.warnings

    hit = Sentinel::Event.new(name: "http.request", path: "/.env", ip: "44.201.231.123", user_agent: "curl/8.0")
    internal = Sentinel::Event.new(name: "http.request", path: "/.env", ip: "10.0.0.5", user_agent: "curl/8.0")
    bot = Sentinel::Event.new(name: "http.request", path: "/.env", ip: "44.201.231.123", user_agent: "Googlebot/2.1")

    assert reimported.rule.matches?(hit)
    refute reimported.rule.matches?(internal)
    refute reimported.rule.matches?(bot)
  end

  test "Rule#build_clone duplicates logic safely as disabled copy" do
    original = Sentinel::Rule.create!(
      name: "Admin 403s",
      description: "Watch admin errors",
      severity: "high",
      event_name: "http.request",
      conditions: { "match" => "all", "conditions" => [ { "field" => "status", "operator" => "eq", "value" => "403" } ] },
      threshold: 10,
      window_seconds: 120,
      group_by: "ip",
      suppress_seconds: 1800,
      enabled: true,
      template_key: "access_denied_burst"
    )

    cloned = original.build_clone
    refute cloned.persisted?
    assert_equal "Admin 403s (copy)", cloned.name
    assert_equal original.description, cloned.description
    assert_equal original.severity, cloned.severity
    assert_equal original.event_name, cloned.event_name
    assert_equal original.conditions, cloned.conditions
    refute_same original.conditions, cloned.conditions
    assert_equal original.threshold, cloned.threshold
    assert_equal original.window_seconds, cloned.window_seconds
    assert_equal original.group_by, cloned.group_by
    assert_equal original.suppress_seconds, cloned.suppress_seconds
    refute cloned.enabled
    assert_nil cloned.template_key
  end
end
