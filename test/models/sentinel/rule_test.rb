require "test_helper"

class SentinelRuleTest < ActiveSupport::TestCase
  test "validates event_name wildcards and comma-separated patterns" do
    rule = Sentinel::Rule.new(name: "Auth", event_name: "auth.*, rack_attack.blocklist")
    assert rule.matches_event_name?("auth.login")
    assert rule.matches_event_name?("auth.logout")
    assert rule.matches_event_name?("rack_attack.blocklist")
    refute rule.matches_event_name?("http.request")
  end

  test "records version history and author on changes" do
    Sentinel::Current.user_label = "secops@example.com"
    rule = Sentinel::Rule.create!(name: "Test rule", severity: "low", event_name: "http.request")
    assert_equal 1, rule.version
    assert_equal 1, rule.versions.count
    assert_equal "secops@example.com", rule.versions.first.author

    # Non-logic change records version entry without bumping version number
    rule.update!(description: "Updated description")
    assert_equal 1, rule.version
    assert_equal 2, rule.versions.count

    # Logic change bumps version number
    rule.update!(threshold: 5)
    assert_equal 2, rule.version
    assert_equal 3, rule.versions.count
  end

  test "parses window and suppress durations and rejects invalid strings" do
    rule = Sentinel::Rule.new(name: "Dur", window: "15m", suppress: "2h")
    assert rule.valid?
    assert_equal 900, rule.window_seconds
    assert_equal 7200, rule.suppress_seconds

    bad = Sentinel::Rule.new(name: "Bad", window: "nope")
    refute bad.valid?
    assert_not_empty bad.errors[:window]
  end

  test "builds valid rules from every built-in template" do
    Sentinel::RuleTemplates.all.each do |template|
      rule = Sentinel::Rule.from_template(template[:key])
      assert rule.valid?, "template #{template[:key]} invalid: #{rule.errors.full_messages.to_sentence}"
    end
  end
end
