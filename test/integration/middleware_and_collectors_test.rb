require "test_helper"

class MiddlewareAndCollectorsTest < ActionDispatch::IntegrationTest
  test "captures http.request events and skips engine and ignored paths" do
    get "/home", headers: { "REMOTE_ADDR" => "203.0.113.10", "User-Agent" => "TestBot/1.0" }
    assert_response :ok

    events = Sentinel.event_store.search(name: "http.request")
    assert_equal 1, events.size
    event = events.first
    assert_equal "/home", event.path
    assert_equal 200, event.status
    assert_equal "success", event.outcome
    assert_equal "203.0.113.10", event.ip
    assert_equal "TestBot/1.0", event.user_agent

    # Engine requests must not be tracked
    get "/sentinel"
    assert_response :ok
    assert_equal 1, Sentinel::EventRecord.count

    # Ignored paths must not be tracked
    get "/up"
    assert_equal 1, Sentinel::EventRecord.count
  end

  test "enriches Sentinel.track calls inside a request with request context" do
    get "/export", headers: { "REMOTE_ADDR" => "198.51.100.9" }
    assert_response :ok

    custom = Sentinel.event_store.search(name: "export.csv")
    assert_equal 1, custom.size
    assert_equal "198.51.100.9", custom.first.ip
    assert_equal "/export", custom.first.path
    assert_equal 1500, custom.first.fetch("metadata.rows")
  end

  test "triggers a rule from live HTTP requests" do
    Sentinel::Rule.create!(
      name: "403 burst",
      severity: "medium",
      event_name: "http.request",
      conditions: { "match" => "all", "conditions" => [ { "field" => "status", "operator" => "eq", "value" => "403" } ] },
      threshold: 2,
      window_seconds: 60,
      group_by: "ip"
    )

    2.times { get "/secret", headers: { "REMOTE_ADDR" => "203.0.113.55" } }
    assert_equal 1, Sentinel::Alert.count
    assert_equal "403 burst (ip: 203.0.113.55)", Sentinel::Alert.first.title
  end

  test "registers Sentinel::Middleware at the end of the middleware stack" do
    initializer = Sentinel::Engine.initializers.find { |i| i.name == "sentinel.middleware" }
    assert_equal :setup_default_session_store, initializer.after
    assert_equal :build_middleware_stack, initializer.before
    assert_equal Sentinel::Middleware, Rails.application.middleware.last.klass
  end

  test "captures Rails.error.report events" do
    Rails.error.report(StandardError.new("boom"), handled: true, severity: :warning, source: "test")
    events = Sentinel.event_store.search(name: "app.error")
    assert_equal 1, events.size
    assert_equal "StandardError", events.first.fetch("metadata.error_class")
    assert_equal true, events.first.fetch("metadata.handled")
  end
end
