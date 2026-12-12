require "test_helper"

class IpIntelUiTest < ActionDispatch::IntegrationTest
  test "IP lookup index, show (IPv4 and IPv6), refresh, and block actions" do
    calls = 0
    Sentinel.config.ip_intel_provider = lambda do |ip|
      calls += 1
      {
        country_code: "US",
        city: "Ashburn",
        region: "Virginia",
        asn: "AS14618",
        org: "Amazon.com, Inc.",
        abuse_score: 42,
        reports_count: calls,
        tags: [ "hosting" ],
        sources: [ "MockIntel" ]
      }
    end

    blocked = []
    Sentinel.config.block_ip_handler = ->(ip, _alert) { blocked << ip }

    rule = Sentinel::Rule.create!(
      name: "Suspicious activity",
      severity: "high",
      event_name: "http.request",
      threshold: 1,
      group_by: "ip"
    )
    alert = Sentinel::Processor.call([
      Sentinel::Event.new(name: "http.request", ip: "44.201.231.123", actor_label: "alice@example.com", path: "/admin", status: 403)
    ]).first
    event = Sentinel::EventRecord.last

    # Index page & search redirect
    get "/sentinel/ips"
    assert_response :ok
    assert_includes response.body, "IP Lookup"
    assert_includes response.body, "44.201.231.123"

    get "/sentinel/ips", params: { ip: "44.201.231.123" }
    assert_redirected_to "/sentinel/ips/44.201.231.123"

    get "/sentinel/ips", params: { ip: "not-valid" }
    assert_response :ok
    assert_includes response.body, "not a valid IPv4 or IPv6 address"

    # Initial IPv4 detail page renders instantly without calling the provider
    get "/sentinel/ips/44.201.231.123"
    assert_response :ok
    assert_equal 0, calls
    assert_includes response.body, "44.201.231.123"
    assert_includes response.body, "data-ip-intel-url=\"/sentinel/ips/44.201.231.123/intel?link_to_detail=0\""
    assert_includes response.body, "Looking up IP intelligence"
    assert_includes response.body, "alice@example.com"
    assert_includes response.body, alert.title

    # Async intel endpoint performs the lookup, caches it, and returns the card partial
    get "/sentinel/ips/44.201.231.123/intel", params: { link_to_detail: "0" }
    assert_response :ok
    assert_equal 1, calls
    assert_includes response.body, "AS14618"
    assert_includes response.body, "Amazon.com, Inc."
    assert_includes response.body, "Ashburn, Virginia, US"
    assert_includes response.body, "42/100"

    # Subsequent IPv4 detail page serves cached intel inline without another provider call
    get "/sentinel/ips/44.201.231.123"
    assert_response :ok
    assert_equal 1, calls
    assert_includes response.body, "AS14618"
    assert_includes response.body, "Amazon.com, Inc."
    assert_includes response.body, "Ashburn, Virginia, US"
    assert_includes response.body, "42/100"
    refute_includes response.body, "Looking up IP intelligence"

    # Force refresh
    assert_equal 1, calls
    post "/sentinel/ips/44.201.231.123/refresh"
    assert_redirected_to "/sentinel/ips/44.201.231.123"
    assert_equal 2, calls

    # Block IP from IP page
    post "/sentinel/ips/44.201.231.123/block"
    assert_redirected_to "/sentinel/ips/44.201.231.123"
    assert_equal [ "44.201.231.123" ], blocked

    # IPv6 detail page renders async placeholder without blocking
    get "/sentinel/ips/2606:4700:4700::1111"
    assert_response :ok
    assert_equal 2, calls
    assert_includes response.body, "2606:4700:4700::1111"
    assert_includes response.body, "data-ip-intel-url"

    # Alert and Event pages display cached IP intelligence card inline
    get "/sentinel/alerts/#{alert.id}"
    assert_response :ok
    assert_equal 2, calls
    assert_includes response.body, "IP intelligence"
    assert_includes response.body, "Amazon.com, Inc."

    get "/sentinel/events/#{event.id}"
    assert_response :ok
    assert_equal 2, calls
    assert_includes response.body, "IP intelligence"
    assert_includes response.body, "AS14618"
  end
end
