require "test_helper"

class ParryIntegrationTest < ActiveSupport::TestCase
  def with_fake_parry(caught_ips: [])
    fake_rule_class = Struct.new(:kind, :value, :name, keyword_init: true) do
      def matches_ip?(ip)
        IPAddr.new(value.to_s).include?(IPAddr.new(ip.to_s))
      rescue IPAddr::Error
        false
      end
    end

    fake_rule_set_class = Class.new do
      def initialize(rules, caught)
        @rules = rules
        @caught = caught
      end

      def blocklisted?(ip)
        !blocklist_rule_for(ip).nil?
      end

      def blocklist_rule_for(ip)
        @rules.find { |r| r.kind == "blocklist" && r.matches_ip?(ip) }
      end

      def caught?(ip)
        @caught.include?(ip.to_s)
      end
    end

    saved_rules = []
    sync_calls = []

    fake_store = Object.new
    fake_store.define_singleton_method(:rules) { saved_rules }
    fake_store.define_singleton_method(:save) do |rule|
      saved_rules << rule
      true
    end
    fake_store.define_singleton_method(:rule_set) do
      fake_rule_set_class.new(saved_rules.dup, caught_ips)
    end

    fake_adapter = Object.new
    fake_adapter.define_singleton_method(:sync_calls) { sync_calls }
    fake_adapter.define_singleton_method(:sync!) do |force: false|
      sync_calls << force
      fake_store.rule_set
    end

    fake_parry = Module.new do
      const_set(:Rule, fake_rule_class)
      define_singleton_method(:store) { fake_store }
      define_singleton_method(:adapter) { fake_adapter }
    end

    Object.const_set(:Parry, fake_parry)
    yield fake_store, fake_adapter
  ensure
    Object.send(:remove_const, :Parry) if Object.const_defined?(:Parry, false)
  end

  test "reports unavailable when Parry is not loaded" do
    refute Sentinel::ParryIntegration.available?
    refute Sentinel::ParryIntegration.blocked?("44.201.231.123")
    assert_raises(Sentinel::Error) { Sentinel::ParryIntegration.block!("44.201.231.123") }
  end

  test "blocks IP permanently with default reason and syncs adapter" do
    with_fake_parry do |store, adapter|
      assert Sentinel::ParryIntegration.available?
      refute Sentinel::ParryIntegration.blocked?("44.201.231.123")

      rule = Sentinel::ParryIntegration.block!("44.201.231.123")
      assert_equal "blocklist", rule.kind
      assert_equal "44.201.231.123", rule.value
      assert_equal "blocked by sentinel", rule.name
      assert_equal 1, store.rules.size
      assert_includes adapter.sync_calls, true

      assert Sentinel::ParryIntegration.blocked?("44.201.231.123")

      # Calling block! again on an already-blocklisted IP does not duplicate rules
      Sentinel::ParryIntegration.block!("44.201.231.123")
      assert_equal 1, store.rules.size
    end
  end

  test "recognizes CIDR blocklists and honeypot-caught hosts as blocked" do
    with_fake_parry(caught_ips: [ "198.51.100.9" ]) do |store, _adapter|
      store.save(::Parry::Rule.new(kind: "blocklist", value: "44.201.231.0/24", name: "subnet"))

      assert Sentinel::ParryIntegration.blocked?("44.201.231.123")
      assert Sentinel::ParryIntegration.blocked?("198.51.100.9")
      refute Sentinel::ParryIntegration.blocked?("8.8.8.8")
    end
  end
end
