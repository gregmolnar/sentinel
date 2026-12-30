require "test_helper"

class Sentinel::EventStore::ActiveRecordTest < ActiveSupport::TestCase
  setup { @store = Sentinel::EventStore::ActiveRecord.new }

  test "stats aggregates events inside the window" do
    record("http.request", ip: "10.0.0.1", outcome: "success", times: 3)
    record("http.request", ip: "10.0.0.2", outcome: "failure", times: 2)
    record("auth.login", ip: "10.0.0.2", outcome: "failure", times: 2)
    record("app.error", ip: nil, outcome: nil)
    record("http.request", ip: "10.0.0.3", outcome: "failure", at: 25.hours.ago, times: 4)

    stats = @store.stats(since: 24.hours.ago)

    assert_equal 8, stats[:total]
    assert_equal 4, stats[:failures]
    assert_equal [ [ "http.request", 5 ], [ "auth.login", 2 ], [ "app.error", 1 ] ], stats[:by_name].to_a
    assert_equal [ [ "10.0.0.2", 4 ], [ "10.0.0.1", 3 ] ], stats[:top_ips].to_a
  end

  test "stats lists only the eight most common event types but totals all of them" do
    10.times { |i| record("custom.#{i}", times: i + 1) }

    stats = @store.stats(since: 24.hours.ago)

    assert_equal 55, stats[:total]
    assert_equal (2..9).map { |i| "custom.#{i}" }.reverse, stats[:by_name].keys
  end

  test "stats is empty but well formed without events" do
    assert_equal({ total: 0, by_name: {}, top_ips: {}, failures: 0 }, @store.stats(since: 24.hours.ago))
  end

  test "stats scans the events table only twice" do
    assert_queries_count(2) { @store.stats(since: 24.hours.ago) }
  end

  private

  def record(name, ip: nil, outcome: nil, at: 1.hour.ago, times: 1)
    times.times { Sentinel::EventRecord.create!(name: name, ip: ip, outcome: outcome, occurred_at: at) }
  end
end
