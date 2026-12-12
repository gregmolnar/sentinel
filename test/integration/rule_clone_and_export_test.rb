require "test_helper"

class RuleCloneAndExportTest < ActionDispatch::IntegrationTest
  test "clones a rule via prefilled form and exports a rule to Sigma YAML" do
    rule = Sentinel::Rule.create!(
      name: "Scraper rate limit",
      description: "Elevated request rate from one host",
      severity: "medium",
      event_name: "http.request",
      conditions: { "match" => "all", "conditions" => [ { "field" => "http_method", "operator" => "eq", "value" => "GET" } ] },
      threshold: 150,
      window_seconds: 60,
      group_by: "ip",
      enabled: true
    )

    # Rule show page links to Clone and Export Sigma
    get "/sentinel/rules/#{rule.id}"
    assert_response :ok
    assert_includes response.body, "Clone"
    assert_includes response.body, "Export Sigma"

    # Clone renders prefilled new rule form with "(copy)" name
    get "/sentinel/rules/#{rule.id}/clone"
    assert_response :ok
    assert_includes response.body, "Scraper rate limit (copy)"
    assert_includes response.body, "Cloned from Scraper rate limit"

    # Export downloads valid Sigma YAML
    get "/sentinel/rules/#{rule.id}/export"
    assert_response :ok
    assert_includes response.headers["Content-Disposition"], "attachment"
    assert_includes response.headers["Content-Disposition"], "scraper-rate-limit.yml"
    assert_includes response.content_type, "yaml"

    parsed = YAML.safe_load(response.body)
    assert_equal "Scraper rate limit", parsed["title"]
    assert_equal "1m", parsed.dig("detection", "timeframe")
    assert_equal "selection | count() by c-ip >= 150", parsed.dig("detection", "condition")
  end
end
