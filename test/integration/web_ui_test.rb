require "test_helper"

class WebUiTest < ActionDispatch::IntegrationTest
  test "renders dashboard, rules, templates, alerts, and events" do
    get "/sentinel"
    assert_response :ok
    assert_includes response.body, "Security overview"

    get "/sentinel/rules/templates"
    assert_response :ok
    assert_includes response.body, "Brute force login from one IP"

    # Create a rule via the form
    post "/sentinel/rules", params: {
      rule: {
        name: "Admin 403s",
        severity: "high",
        event_name: "http.request",
        conditions_json: JSON.generate({ match: "all", conditions: [ { field: "status", operator: "eq", value: "403" } ] }),
        threshold: 1,
        window: "5m",
        group_by: "ip",
        suppress: "1h",
        enabled: "1",
        notify: "1"
      }
    }
    assert_response :redirect
    rule = Sentinel::Rule.last
    assert_equal "Admin 403s", rule.name

    follow_redirect!
    assert_response :ok
    assert_includes response.body, "Admin 403s"

    # Test rule against a sample event
    post "/sentinel/rules/#{rule.id}/test", params: {
      mode: "sample",
      sample: JSON.generate({ name: "http.request", status: 403, ip: "1.2.3.4" })
    }
    assert_response :ok
    assert_includes response.body, "match"

    # Toggle rule off and back on
    patch "/sentinel/rules/#{rule.id}/toggle"
    assert_response :redirect
    refute rule.reload.enabled
    patch "/sentinel/rules/#{rule.id}/toggle"
    assert rule.reload.enabled

    # Trigger an alert and triage it in the UI
    Sentinel::Processor.call([ Sentinel::Event.new(name: "http.request", status: 403, ip: "10.0.0.5") ])
    alert = Sentinel::Alert.last

    get "/sentinel/alerts"
    assert_response :ok
    assert_includes response.body, alert.title

    get "/sentinel/alerts/#{alert.id}"
    assert_response :ok
    assert_includes response.body, "10.0.0.5"

    # Add a note
    post "/sentinel/alerts/#{alert.id}/notes", params: { note: { body: "Investigating this IP" } }
    assert_response :redirect
    assert_equal 1, alert.notes.count

    # Resolve the alert
    patch "/sentinel/alerts/#{alert.id}", params: { status: "resolved" }
    assert_response :redirect
    assert_equal "resolved", alert.reload.status

    # Browse events
    get "/sentinel/events", params: { ip: "10.0.0.5" }
    assert_response :ok
    assert_includes response.body, "http.request"

    event = Sentinel::EventRecord.last
    get "/sentinel/events/#{event.id}"
    assert_response :ok
    assert_includes response.body, "10.0.0.5"
  end

  test "runs configured response handlers from alert page" do
    blocked = []
    Sentinel.config.block_ip_handler = ->(ip, _alert) { blocked << ip }

    rule = Sentinel::Rule.create!(name: "Bad IP", severity: "high", event_name: "http.request", threshold: 1)
    alert = Sentinel::Processor.call([ Sentinel::Event.new(name: "http.request", ip: "198.51.100.77") ]).first

    post "/sentinel/alerts/#{alert.id}/block_ip", params: { value: "198.51.100.77" }
    assert_response :redirect
    assert_equal [ "198.51.100.77" ], blocked
    assert_equal "resolved", alert.reload.status
    assert_not_nil alert.resolved_at
    assert_includes alert.notes.last.body, "Block IP: 198.51.100.77"

    # Blocking again on an already-resolved alert still records a note
    assert_difference -> { alert.notes.count }, 1 do
      post "/sentinel/alerts/#{alert.id}/block_ip", params: { value: "198.51.100.77" }
      assert_response :redirect
    end
    assert_equal "resolved", alert.reload.status
  end

  test "does not resolve alert when blocking host fails" do
    Sentinel.config.block_ip_handler = ->(_ip, _alert) { raise "firewall unreachable" }

    Sentinel::Rule.create!(name: "Bad IP", severity: "high", event_name: "http.request", threshold: 1)
    alert = Sentinel::Processor.call([ Sentinel::Event.new(name: "http.request", ip: "198.51.100.78") ]).first

    post "/sentinel/alerts/#{alert.id}/block_ip", params: { value: "198.51.100.78" }
    assert_redirected_to "/sentinel/alerts/#{alert.id}"
    assert_equal "open", alert.reload.status
    assert_nil alert.resolved_at
  end

  test "shows unavailable notice on events page when using Null store" do
    Sentinel.config.event_store = :none
    get "/sentinel/events"
    assert_response :ok
    assert_includes response.body, "does not support searching"
  end

  test "enforces custom authenticate proc and HTTP basic auth" do
    Sentinel.config.authenticate = -> { false }
    get "/sentinel"
    assert_response :forbidden

    Sentinel.config.authenticate = -> { true }
    get "/sentinel"
    assert_response :ok

    Sentinel.reset_config!
    Sentinel.config.authenticate = -> { redirect_to "/login" }
    get "/sentinel"
    assert_redirected_to "/login"

    Sentinel.reset_config!
    Sentinel.config.http_basic_auth_user = "admin"
    Sentinel.config.http_basic_auth_password = "secret"
    get "/sentinel"
    assert_response :unauthorized

    get "/sentinel", headers: { "Authorization" => ActionController::HttpAuthentication::Basic.encode_credentials("admin", "secret") }
    assert_response :ok
  end

  test "a nil from the authenticate proc is denied" do
    # e.g. `current_user&.admin?` when nobody is signed in
    Sentinel.config.authenticate = -> { nil }
    get "/sentinel"
    assert_response :forbidden

    post "/sentinel/rules", params: { rule: { name: "sneaky" } }
    assert_response :forbidden
    assert_not Sentinel::Rule.exists?(name: "sneaky")
  end

  test "imports Sigma rules via preview and direct save" do
    get "/sentinel/rules/import"
    assert_response :ok
    assert_includes response.body, "Import Sigma rules"

    sigma_yaml = <<~YAML
      title: Sigma 403 Scanner
      level: high
      logsource:
        category: webserver
      detection:
        selection:
          sc-status:
            - 401
            - 403
        condition: selection | count() by c-ip >= 5
        timeframe: 5m
    YAML

    # Preview renders the rule form without saving
    assert_no_difference "Sentinel::Rule.count" do
      post "/sentinel/rules/import", params: { yaml: sigma_yaml, mode: "preview" }
      assert_response :ok
      assert_includes response.body, "Sigma 403 Scanner"
      assert_includes response.body, "Create rule"
    end

    # Direct import saves the rule
    assert_difference "Sentinel::Rule.count", 1 do
      post "/sentinel/rules/import", params: { yaml: sigma_yaml, mode: "save", enable: "1" }
      assert_response :redirect
    end

    rule = Sentinel::Rule.last
    assert_equal "Sigma 403 Scanner", rule.name
    assert_equal "high", rule.severity
    assert_equal 5, rule.threshold
    assert_equal "ip", rule.group_by
    assert rule.enabled

    # Invalid YAML returns 422 with error message
    post "/sentinel/rules/import", params: { yaml: "title: missing detection", mode: "save" }
    assert_response :unprocessable_entity
    assert_includes response.body, "missing a &#39;detection&#39; section"
  end
end
