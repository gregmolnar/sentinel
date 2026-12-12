require "test_helper"

class SentinelRuleTesterTest < ActiveSupport::TestCase
  test "replays recent events and finds triggering groups" do
    t = Time.current
    events = [
      Sentinel::Event.new(name: "auth.login", outcome: "failure", ip: "1.1.1.1", occurred_at: t - 20),
      Sentinel::Event.new(name: "auth.login", outcome: "failure", ip: "1.1.1.1", occurred_at: t - 10),
      Sentinel::Event.new(name: "auth.login", outcome: "failure", ip: "1.1.1.1", occurred_at: t - 5),
      Sentinel::Event.new(name: "auth.login", outcome: "failure", ip: "2.2.2.2", occurred_at: t - 5),
      Sentinel::Event.new(name: "auth.login", outcome: "success", ip: "1.1.1.1", occurred_at: t - 2)
    ]
    Sentinel.event_store.write(events)

    rule = Sentinel::Rule.from_template("brute_force_ip")
    rule.threshold = 3
    rule.save!

    result = Sentinel::RuleTester.new(rule).against_recent
    assert_equal 5, result.scanned
    assert_equal 4, result.matched
    assert_equal 1, result.triggering_groups.size
    assert_equal "1.1.1.1", result.triggering_groups.first[:value]
    assert_equal 3, result.triggering_groups.first[:peak]
  end

  test "explains a sample event match and mismatch" do
    rule = Sentinel::Rule.from_template("brute_force_ip")
    tester = Sentinel::RuleTester.new(rule)

    hit = tester.against_event(Sentinel::Event.new(name: "auth.login", outcome: "failure"))
    assert hit.matched
    assert hit.name_matched

    miss = tester.against_event(Sentinel::Event.new(name: "auth.login", outcome: "success"))
    refute miss.matched
    assert miss.name_matched
    refute miss.explanation[:result]
  end
end
