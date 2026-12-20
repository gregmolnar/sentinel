require "test_helper"

class ParryIntegrationUiTest < ActionDispatch::IntegrationTest
  def with_fake_parry
    fake_rule_class = Struct.new(:kind, :value, :name, keyword_init: true) do
      def matches_ip?(ip)
        IPAddr.new(value.to_s).include?(IPAddr.new(ip.to_s))
      rescue IPAddr::Error
        false
      end
    end

    fake_rule_set_class = Class.new do
      def initialize(rules)
        @rules = rules
      end

      def blocklisted?(ip)
        !blocklist_rule_for(ip).nil?
      end

      def blocklist_rule_for(ip)
        @rules.find { |r| r.kind == "blocklist" && r.matches_ip?(ip) }
      end

      def caught?(_ip)
        false
      end
    end

    saved_rules = []
    fake_store = Object.new
    fake_store.define_singleton_method(:rules) { saved_rules }
    fake_store.define_singleton_method(:save) do |rule|
      saved_rules << rule
      true
    end
    fake_store.define_singleton_method(:rule_set) { fake_rule_set_class.new(saved_rules.dup) }

    fake_adapter = Object.new
    fake_adapter.define_singleton_method(:sync!) { |force: false| fake_store.rule_set }

    fake_parry = Module.new do
      const_set(:Rule, fake_rule_class)
      define_singleton_method(:store) { fake_store }
      define_singleton_method(:adapter) { fake_adapter }
    end

    Object.const_set(:Parry, fake_parry)
    yield fake_store
  ensure
    Object.send(:remove_const, :Parry) if Object.const_defined?(:Parry, false)
  end

  test "shows Block host button and blocked indicators when Parry is available" do
    with_fake_parry do |store|
      Sentinel::Rule.create!(
        name: "Admin probe",
        severity: "high",
        event_name: "http.request",
        threshold: 1,
        group_by: "ip"
      )
      alert = Sentinel::Processor.call([
        Sentinel::Event.new(name: "http.request", ip: "44.201.231.123", path: "/.env", status: 403)
      ]).first
      event = Sentinel::EventRecord.last

      # Before blocking: Block host button is shown on alert, event, and IP pages
      get "/sentinel/alerts/#{alert.id}"
      assert_response :ok
      assert_includes response.body, "Block host"
      refute_includes response.body, "Host blocked in Parry"

      get "/sentinel/events/#{event.id}"
      assert_response :ok
      assert_includes response.body, "Block host"

      get "/sentinel/ips/44.201.231.123"
      assert_response :ok
      assert_includes response.body, "Block host"
      refute_includes response.body, "Blocked in Parry"

      # Block via alert page
      post "/sentinel/alerts/#{alert.id}/block_ip", params: { value: "44.201.231.123" }
      assert_redirected_to "/sentinel/alerts/#{alert.id}"

      assert_equal 1, store.rules.size
      assert_equal "blocklist", store.rules.first.kind
      assert_equal "44.201.231.123", store.rules.first.value
      assert_equal "blocked by sentinel", store.rules.first.name
      assert_equal "resolved", alert.reload.status
      assert_not_nil alert.resolved_at
      assert_includes alert.notes.last.body, "Blocked host via Parry: 44.201.231.123"

      # After blocking: blocked indicator appears and Block host button is hidden
      get "/sentinel/alerts/#{alert.id}"
      assert_response :ok
      assert_includes response.body, "Host blocked in Parry"
      refute_includes response.body, ">Block host<"

      get "/sentinel/ips/44.201.231.123"
      assert_response :ok
      assert_includes response.body, "Blocked in Parry"
      refute_includes response.body, ">Block host<"

      get "/sentinel/events/#{event.id}"
      assert_response :ok
      assert_includes response.body, "Blocked in Parry"

      get "/sentinel/events"
      assert_response :ok
      assert_includes response.body, "Blocked in Parry"

      get "/sentinel"
      assert_response :ok
      assert_includes response.body, "Blocked in Parry"
    end
  end

  test "blocks host from IP page via Parry" do
    with_fake_parry do |store|
      post "/sentinel/ips/44.201.231.123/block"
      assert_redirected_to "/sentinel/ips/44.201.231.123"

      assert_equal 1, store.rules.size
      assert_equal "44.201.231.123", store.rules.first.value
      assert_equal "blocked by sentinel", store.rules.first.name
    end
  end

  test "hides Block host button when Parry is not available" do
    get "/sentinel/ips/44.201.231.123"
    assert_response :ok
    refute_includes response.body, "Block host"
    refute_includes response.body, "Blocked in Parry"
  end
end
