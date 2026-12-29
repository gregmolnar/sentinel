require "test_helper"

class Sentinel::Collectors::RackAttackTest < ActiveSupport::TestCase
  # Like Rack::Attack::Request: a plain Rack::Request, without the ActionDispatch methods.
  class AttackRequest < ::Rack::Request; end

  test "records a blocked request with its request context" do
    assert_difference -> { Sentinel::EventRecord.where(name: "rack_attack.blocklist").count }, 1 do
      instrument("blocklist.rack_attack", :blocklist, "bad hosts")
    end

    event = Sentinel::EventRecord.where(name: "rack_attack.blocklist").last
    assert_equal "203.0.113.9", event.ip
    assert_equal "/wp-login.php", event.path
    assert_equal "POST", event.http_method
    assert_equal "scanner/1.0", event.user_agent
    assert_equal "req-1", event.request_id
    assert_equal "failure", event.outcome
    assert_equal "bad hosts", event.metadata["matched"]
  end

  test "records a throttled request" do
    assert_difference -> { Sentinel::EventRecord.where(name: "rack_attack.throttle").count }, 1 do
      instrument("throttle.rack_attack", :throttle, "logins")
    end
  end

  test "ignores safelisted requests" do
    assert_no_difference -> { Sentinel::EventRecord.count } do
      instrument("safelist.rack_attack", :safelist, "office")
    end
  end

  private

  def instrument(name, type, matched)
    env = Rack::MockRequest.env_for("/wp-login.php", method: "POST", "REMOTE_ADDR" => "203.0.113.9",
                                    "HTTP_USER_AGENT" => "scanner/1.0", "action_dispatch.request_id" => "req-1",
                                    "rack.attack.match_type" => type, "rack.attack.matched" => matched)
    ActiveSupport::Notifications.instrument(name, request: AttackRequest.new(env))
  end
end
