require "test_helper"

class WardenCollectorTest < ActiveSupport::TestCase
  User = Struct.new(:id, :email)

  class PasswordStrategy < Warden::Strategies::Base
    def authenticate!
      params["password"] == "secret" ? success!(User.new(1, "user@example.com")) : fail!("invalid")
    end
  end

  setup do
    Warden::Strategies.add(:sentinel_test_password, PasswordStrategy)
    failure_app = ->(_env) { [ 401, {}, [ "denied" ] ] }
    endpoint = lambda do |env|
      env["warden"].authenticate!(:sentinel_test_password)
      if env["PATH_INFO"] == "/logout"
        env["warden"].logout
        return [ 200, {}, [ "bye" ] ]
      end
      [ 200, {}, [ "welcome" ] ]
    end
    @app = Warden::Manager.new(endpoint) { |manager| manager.failure_app = failure_app }
  end

  teardown do
    Warden::Strategies._strategies.delete(:sentinel_test_password)
  end

  test "a successful login is not broken and records the strategy label" do
    response = post("/login", password: "secret")

    assert_equal 200, response.status
    event = Sentinel::EventRecord.where(name: "auth.login").sole
    assert_equal "success", event.outcome
    assert_equal "sentinel_test_password", event.metadata["strategy"]
  end

  test "a failed login is recorded with the attempted login" do
    response = post("/login", password: "wrong", email: "Someone@Example.com")

    assert_equal 401, response.status
    event = Sentinel::EventRecord.where(name: "auth.login").sole
    assert_equal "failure", event.outcome
    assert_equal "someone@example.com", event.metadata["login"]
  end

  test "a logout is recorded" do
    post("/logout", password: "secret")

    assert Sentinel::EventRecord.exists?(name: "auth.logout")
  end

  test "an error while tracking never blocks authentication" do
    original = Sentinel.method(:track)
    Sentinel.define_singleton_method(:track) { |*, **| raise "boom" }

    assert_equal 200, post("/login", password: "secret").status
    assert_equal 401, post("/login", password: "wrong").status
    assert_equal 200, post("/logout", password: "secret").status
  ensure
    Sentinel.define_singleton_method(:track, original)
  end

  test "strategy_label falls back to the class name for unregistered strategies" do
    unregistered = Class.new(Warden::Strategies::Base) { def self.name = "CustomStrategy" }.new({})
    assert_equal "CustomStrategy", Sentinel::Collectors::Warden.strategy_label(unregistered)
    assert_nil Sentinel::Collectors::Warden.strategy_label(nil)
  end

  private

  def post(path, params)
    Rack::MockRequest.new(@app).post(path, params: params, "rack.session" => {})
  end
end
