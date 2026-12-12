require "test_helper"

class SentinelAlertTest < ActiveSupport::TestCase
  test "transitions status, assigns, and records audit notes" do
    rule = Sentinel::Rule.create!(name: "Spike", severity: "high", event_name: "http.request", threshold: 1)
    alert = Sentinel::Processor.call([ Sentinel::Event.new(name: "http.request", status: 500, ip: "1.2.3.4") ]).first

    alert.transition_to!("acknowledged", by: "alice")
    assert_equal "acknowledged", alert.status
    assert_nil alert.resolved_at

    alert.transition_to!("resolved", by: "alice", note: "Fixed upstream")
    assert_equal "resolved", alert.status
    assert alert.resolved_at.present?
    assert_equal "alice", alert.resolved_by

    alert.assign!("bob", by: "alice")
    assert_equal "bob", alert.assignee
    assert_equal 3, alert.notes.count
  end

  test "PruneJob removes old events and old closed alerts" do
    Sentinel.config.retention = 7.days
    Sentinel.config.alert_retention = 7.days

    Sentinel.event_store.write([
      Sentinel::Event.new(name: "old", occurred_at: 10.days.ago),
      Sentinel::Event.new(name: "fresh", occurred_at: 1.hour.ago)
    ])

    rule = Sentinel::Rule.create!(name: "Test", severity: "low", event_name: "x", threshold: 1)
    old_alert = Sentinel::Alert.create!(
      rule: rule, rule_name: rule.name, title: "Old", severity: "low", status: "resolved",
      fingerprint: "a", first_seen_at: 10.days.ago, last_seen_at: 10.days.ago, resolved_at: 10.days.ago
    )
    open_alert = Sentinel::Alert.create!(
      rule: rule, rule_name: rule.name, title: "Open", severity: "low", status: "open",
      fingerprint: "b", first_seen_at: 10.days.ago, last_seen_at: 10.days.ago
    )

    Sentinel::PruneJob.perform_now

    assert_equal [ "fresh" ], Sentinel::EventRecord.pluck(:name)
    assert_nil Sentinel::Alert.find_by(id: old_alert.id)
    assert Sentinel::Alert.exists?(open_alert.id)
  end

  test "prevents duplicate active alerts for the same rule and fingerprint and guards reopen" do
    rule = Sentinel::Rule.create!(name: "Scraper", severity: "medium", event_name: "http.request", threshold: 1, group_by: "ip")
    first = Sentinel::Processor.call([ Sentinel::Event.new(name: "http.request", ip: "44.201.231.123") ]).first

    assert_raises(ActiveRecord::RecordNotUnique) do
      Sentinel::Alert.create!(
        rule: rule, rule_name: rule.name, title: first.title, severity: "medium",
        status: "open", fingerprint: first.fingerprint, group_value: "44.201.231.123",
        first_seen_at: Time.current, last_seen_at: Time.current
      )
    end

    # Resolving allows a new active alert to be created later
    first.transition_to!("resolved", by: "alice")
    second = Sentinel::Processor.call([ Sentinel::Event.new(name: "http.request", ip: "44.201.231.123") ]).first
    refute_equal first.id, second.id

    # Reopening the resolved alert while an active one exists is rejected cleanly
    assert_raises(ArgumentError) { first.transition_to!("open", by: "alice") }
  end
end
