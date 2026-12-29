require "test_helper"

class SentinelProcessorTest < ActiveSupport::TestCase
  test "triggers an alert when threshold is reached and deduplicates subsequent hits" do
    notifications = []
    Sentinel.config.notifiers = [ ->(alert) { notifications << alert } ]

    rule = Sentinel::Rule.create!(
      name: "Brute force",
      severity: "high",
      event_name: "auth.login",
      conditions: { "match" => "all", "conditions" => [ { "field" => "outcome", "operator" => "eq", "value" => "failure" } ] },
      threshold: 3,
      window_seconds: 300,
      group_by: "ip",
      suppress_seconds: 3600
    )

    t = Time.current
    2.times do |i|
      alerts = Sentinel::Processor.call([ Sentinel::Event.new(name: "auth.login", outcome: "failure", ip: "1.2.3.4", occurred_at: t + i) ])
      assert_empty alerts
    end

    # Different IP has its own bucket
    assert_empty Sentinel::Processor.call([ Sentinel::Event.new(name: "auth.login", outcome: "failure", ip: "5.6.7.8", occurred_at: t + 2) ])

    # Third hit for 1.2.3.4 triggers the alert
    alerts = Sentinel::Processor.call([ Sentinel::Event.new(name: "auth.login", outcome: "failure", ip: "1.2.3.4", occurred_at: t + 3) ])
    assert_equal 1, alerts.size
    alert = alerts.first
    assert_equal rule.id, alert.rule_id
    assert_equal "Brute force (ip: 1.2.3.4)", alert.title
    assert_equal "open", alert.status
    assert_equal 1, notifications.size

    # Fourth hit folds into the existing open alert without re-notifying (within suppress window)
    alerts = Sentinel::Processor.call([ Sentinel::Event.new(name: "auth.login", outcome: "failure", ip: "1.2.3.4", occurred_at: t + 4) ])
    assert_equal alert.id, alerts.first.id
    assert_equal 1, Sentinel::Alert.count
    assert_equal 4, alert.reload.event_count
    assert_equal 1, notifications.size
  end

  test "high_request_rate template alerts on request volume from a single IP" do
    rule = Sentinel::Rule.from_template("high_request_rate")
    rule.save!

    t = Time.current
    request = ->(ip, status) { Sentinel::Event.new(name: "http.request", ip: ip, status: status, occurred_at: t) }

    # One short of the threshold, whatever the response status, plus traffic from another IP
    below = Array.new(rule.threshold - 1) { |i| request.call("1.2.3.4", i.even? ? 200 : 404) }
    assert_empty Sentinel::Processor.call(below + [ request.call("5.6.7.8", 200) ])

    alerts = Sentinel::Processor.call([ request.call("1.2.3.4", 200) ])
    assert_equal [ "High request rate from one IP (ip: 1.2.3.4)" ], alerts.map(&:title)
  end

  test "dry-run rules record dry_run alerts without notifying" do
    notified = false
    Sentinel.config.notifiers = [ ->(_alert) { notified = true } ]

    Sentinel::Rule.create!(
      name: "Dry run test",
      severity: "low",
      event_name: "export.csv",
      dry_run: true,
      threshold: 1
    )

    Sentinel::Processor.call([ Sentinel::Event.new(name: "export.csv") ])
    assert_equal 1, Sentinel::Alert.count
    assert Sentinel::Alert.first.dry_run
    refute notified
  end

  test "works with the Null event store without persisting raw events" do
    Sentinel.config.event_store = :none
    Sentinel::Rule.create!(name: "Immediate", severity: "medium", event_name: "custom.hit", threshold: 1)

    Sentinel::Processor.call([ Sentinel::Event.new(name: "custom.hit", ip: "9.9.9.9") ])
    assert_equal 0, Sentinel::EventRecord.count
    assert_equal 1, Sentinel::Alert.count
  end

  test "editing rule logic bumps version and resets counter bucket" do
    rule = Sentinel::Rule.create!(name: "Errors", severity: "medium", event_name: "app.error", threshold: 2, window_seconds: 300)
    Sentinel::Processor.call([ Sentinel::Event.new(name: "app.error") ])
    assert_equal 0, Sentinel::Alert.count

    rule.update!(threshold: 3)
    assert_equal 2, rule.version
    Sentinel::RuleSet.reset!

    Sentinel::Processor.call([ Sentinel::Event.new(name: "app.error") ])
    assert_equal 0, Sentinel::Alert.count
  end

  test "AlertRecorder folds into existing active alert when racing on RecordNotUnique" do
    rule = Sentinel::Rule.create!(name: "Scraper", severity: "medium", event_name: "http.request", threshold: 1, group_by: "ip")
    event1 = Sentinel::Event.new(name: "http.request", ip: "44.201.231.123", path: "/a")
    event2 = Sentinel::Event.new(name: "http.request", ip: "44.201.231.123", path: "/b")

    existing = Sentinel::AlertRecorder.record(rule, "44.201.231.123", event1, 1)
    assert_equal 1, Sentinel::Alert.count

    # Simulate a race where find_active_alert misses on the first lookup and create! hits RecordNotUnique
    first_lookup = true
    original_find = Sentinel::AlertRecorder.method(:find_active_alert)
    Sentinel::AlertRecorder.define_singleton_method(:find_active_alert) do |r, fp|
      if first_lookup
        first_lookup = false
        nil
      else
        original_find.call(r, fp)
      end
    end

    begin
      result = Sentinel::AlertRecorder.record(rule, "44.201.231.123", event2, 2)
      assert_equal existing.id, result.id
      assert_equal 1, Sentinel::Alert.count
      assert_equal 2, existing.reload.event_count
    ensure
      Sentinel::AlertRecorder.define_singleton_method(:find_active_alert, original_find)
    end
  end
end
