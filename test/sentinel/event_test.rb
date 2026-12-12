require "test_helper"

class SentinelEventTest < ActiveSupport::TestCase
  DummyUser = Struct.new(:id, :email)

  test "normalizes attributes and actor" do
    user = DummyUser.new(42, "alice@example.com")
    event = Sentinel::Event.new(
      name: "auth.login",
      outcome: "success",
      ip: "203.0.113.5",
      status: "200",
      actor: user,
      metadata: { login: "alice@example.com", nested: { role: "admin" }, tags: %w[web oauth] }
    )

    assert_equal "auth.login", event.name
    assert_equal 200, event.status
    assert_equal "SentinelEventTest::DummyUser", event.actor_type
    assert_equal "42", event.actor_id
    assert_equal "alice@example.com", event.actor_label
    assert event.actor?

    assert_equal "203.0.113.5", event.fetch("ip")
    assert_equal "alice@example.com", event.fetch("metadata.login")
    assert_equal "alice@example.com", event.fetch("login")
    assert_equal "admin", event.fetch("metadata.nested.role")
    assert_equal "oauth", event.fetch("metadata.tags.1")
    assert_nil event.fetch("metadata.missing")
  end

  test "round-trips through to_h and from_h" do
    original = Sentinel::Event.new(
      name: "http.request",
      ip: "198.51.100.1",
      path: "/admin",
      status: 403,
      metadata: { "controller" => "admin/users" }
    )

    reconstructed = Sentinel::Event.from_h(original.to_h)
    assert_equal original.name, reconstructed.name
    assert_equal original.ip, reconstructed.ip
    assert_equal original.path, reconstructed.path
    assert_equal original.status, reconstructed.status
    assert_equal "admin/users", reconstructed.fetch("metadata.controller")
    assert_in_delta original.occurred_at.to_f, reconstructed.occurred_at.to_f, 0.001
  end

  test "collects field_paths for autocomplete" do
    event = Sentinel::Event.new(name: "test", ip: "1.2.3.4", metadata: { a: { b: 1 } })
    paths = event.field_paths
    assert_includes paths, "name"
    assert_includes paths, "ip"
    assert_includes paths, "metadata.a"
    assert_includes paths, "metadata.a.b"
  end
end
