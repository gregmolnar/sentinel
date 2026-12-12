require "test_helper"

class SentinelSigmaImporterTest < ActiveSupport::TestCase
  test "imports a webserver Sigma rule with modifiers, negation, CIDR, and count/timeframe aggregation" do
    yaml = <<~YAML
      title: Suspicious Web Probing
      id: 11111111-2222-3333-4444-555555555555
      author: SecOps
      description: Detects scanners probing for sensitive files
      level: high
      logsource:
        category: webserver
      detection:
        selection_path:
          cs-uri-stem|contains:
            - '.env'
            - 'wp-admin'
        filter_local:
          c-ip|cidr:
            - '10.0.0.0/8'
            - '127.0.0.0/8'
        condition: selection_path and not filter_local | count() by c-ip > 2
        timeframe: 10m
    YAML

    entries = Sentinel::SigmaImporter.parse(yaml)
    assert_equal 1, entries.size
    entry = entries.first
    rule = entry.rule

    assert_empty entry.warnings
    assert rule.valid?, rule.errors.full_messages.to_sentence
    assert_equal "Suspicious Web Probing", rule.name
    assert_equal "high", rule.severity
    assert_equal "http.request", rule.event_name
    assert_equal 3, rule.threshold
    assert_equal 600, rule.window_seconds
    assert_equal "ip", rule.group_by
    refute rule.enabled
    assert_includes rule.description, "11111111-2222-3333-4444-555555555555"

    # Evaluate against real events!
    external_probe = Sentinel::Event.new(name: "http.request", path: "/.env", ip: "203.0.113.5")
    local_probe = Sentinel::Event.new(name: "http.request", path: "/.env", ip: "10.0.0.5")
    benign = Sentinel::Event.new(name: "http.request", path: "/home", ip: "203.0.113.5")

    assert rule.matches?(external_probe)
    refute rule.matches?(local_probe)
    refute rule.matches?(benign)
  end

  test "supports wildcards, |all, |re, |startswith, |endswith, |exists, and numeric modifiers" do
    yaml = <<~YAML
      title: Complex Modifiers
      level: informational
      logsource:
        category: authentication
      detection:
        sel:
          cs-uri-stem|startswith: '/api/'
          cs-uri-stem|endswith: '.csv'
          cs-user-agent|all|contains:
            - 'python'
            - 'requests'
          sc-status|gte: 400
          custom_field: 'admin*'
          cs-username|exists: true
        condition: sel
    YAML

    rule = Sentinel::SigmaImporter.parse(yaml).first.rule
    assert rule.valid?, rule.errors.full_messages.to_sentence
    assert_equal "info", rule.severity
    assert_equal "auth.login", rule.event_name

    matching = Sentinel::Event.new(
      name: "auth.login",
      path: "/api/users.csv",
      user_agent: "python-requests/2.31",
      status: 403,
      actor_label: "alice",
      metadata: { "custom_field" => "admin_panel" }
    )
    missing_ua = Sentinel::Event.new(
      name: "auth.login",
      path: "/api/users.csv",
      user_agent: "python-urllib",
      status: 403,
      actor_label: "alice",
      metadata: { "custom_field" => "admin_panel" }
    )

    assert rule.matches?(matching)
    refute rule.matches?(missing_ua)
  end

  test "supports '1 of selection*' and 'all of them' and multi-document YAML" do
    yaml = <<~YAML
      title: Any Selection
      level: medium
      detection:
        selection_a:
          status: 401
        selection_b:
          status: 403
        condition: 1 of selection_*
      ---
      title: All Of Them
      level: critical
      detection:
        s1:
          http_method: POST
        s2:
          path|re: '^/admin'
        condition: all of them
    YAML

    entries = Sentinel::SigmaImporter.parse(yaml, enabled: true)
    assert_equal 2, entries.size

    r1, r2 = entries.map(&:rule)
    assert r1.enabled
    assert r1.matches?(Sentinel::Event.new(name: "http.request", status: 401))
    assert r1.matches?(Sentinel::Event.new(name: "http.request", status: 403))
    refute r1.matches?(Sentinel::Event.new(name: "http.request", status: 200))

    assert_equal "critical", r2.severity
    assert r2.matches?(Sentinel::Event.new(name: "http.request", http_method: "POST", path: "/admin/users"))
    refute r2.matches?(Sentinel::Event.new(name: "http.request", http_method: "GET", path: "/admin/users"))
  end

  test "raises Sentinel::Error on invalid or incomplete YAML" do
    assert_raises(Sentinel::Error) { Sentinel::SigmaImporter.parse("") }
    assert_raises(Sentinel::Error) { Sentinel::SigmaImporter.parse("title: [unclosed") }
    assert_raises(Sentinel::Error) { Sentinel::SigmaImporter.parse("title: Missing detection") }
    assert_raises(Sentinel::Error) { Sentinel::SigmaImporter.parse("--- !ruby/object:Object {}") }
  end

  test "safe_load_stream_fallback handles multi-document YAML, dates, aliases, and rejects disallowed classes" do
    importer = Sentinel::SigmaImporter.new
    yaml = <<~YAML
      title: First
      date: 2026-12-14
      shared: &shared
        status: 401
      detection:
        sel: *shared
        condition: sel
      ---
      title: Second
      detection:
        sel:
          status: 403
        condition: sel
    YAML

    docs = importer.send(:safe_load_stream_fallback, yaml).compact
    assert_equal 2, docs.size
    assert_equal "First", docs[0]["title"]
    assert_equal Date.new(2026, 12, 14), docs[0]["date"]
    assert_equal({ "status" => 401 }, docs[0]["detection"]["sel"])
    assert_equal "Second", docs[1]["title"]

    assert_raises(Psych::DisallowedClass) do
      importer.send(:safe_load_stream_fallback, "--- !ruby/object:Object {}")
    end
  end
end
