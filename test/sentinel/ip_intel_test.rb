require "test_helper"

class IpIntelTest < ActiveSupport::TestCase
  test "Result computes risk levels and merges cleanly" do
    assert_equal "internal", Sentinel::IpIntel::Result.new(ip: "10.0.0.1", scope: "private").risk_level
    assert_equal "clean", Sentinel::IpIntel::Result.new(ip: "1.1.1.1", scope: "public", abuse_score: 0).risk_level
    assert_equal "low", Sentinel::IpIntel::Result.new(ip: "1.1.1.1", scope: "public", abuse_score: 10).risk_level
    assert_equal "medium", Sentinel::IpIntel::Result.new(ip: "1.1.1.1", scope: "public", abuse_score: 35).risk_level
    assert_equal "high", Sentinel::IpIntel::Result.new(ip: "1.1.1.1", scope: "public", abuse_score: 60).risk_level
    assert_equal "critical", Sentinel::IpIntel::Result.new(ip: "1.1.1.1", scope: "public", abuse_score: 90).risk_level
    assert_equal "medium", Sentinel::IpIntel::Result.new(ip: "1.1.1.1", scope: "public", tags: [ "tor" ]).risk_level
    assert_equal "high", Sentinel::IpIntel::Result.new(ip: "1.1.1.1", scope: "public", tags: [ "malicious" ]).risk_level
    assert_equal "unknown", Sentinel::IpIntel::Result.new(ip: "1.1.1.1", scope: "public").risk_level

    a = Sentinel::IpIntel::Result.new(
      ip: "44.201.231.123", version: 4, scope: "public",
      city: "Ashburn", region: "Virginia", country_code: "US",
      asn: "AS14618", org: "Amazon.com, Inc.",
      abuse_score: 10, reports_count: 2, tags: [ "hosting" ], sources: [ "Ipinfo" ]
    )
    b = Sentinel::IpIntel::Result.new(
      ip: "44.201.231.123", isp: "Amazon Data Services",
      abuse_score: 65, reports_count: 14, tags: [ "hosting", "proxy" ], sources: [ "AbuseIpdb" ]
    )

    merged = a.merge(b)
    assert_equal "Ashburn, Virginia, US", merged.location
    assert_equal "AS14618", merged.asn
    assert_equal "Amazon.com, Inc.", merged.org
    assert_equal "Amazon Data Services", merged.isp
    assert_equal 65, merged.abuse_score
    assert_equal 14, merged.reports_count
    assert_equal "high", merged.risk_level
    assert_equal %w[hosting proxy], merged.tags
    assert_equal %w[Ipinfo AbuseIpdb], merged.sources

    roundtrip = Sentinel::IpIntel::Result.from_h(merged.to_h)
    assert_equal merged.to_h, roundtrip.to_h
  end

  test "Local classifies IPv4 and IPv6 scopes and checks allowlist/blocklist" do
    provider = Sentinel::IpIntel::Local.new(
      allowlist: [ "44.201.231.0/24" ],
      blocklist: [ "8.8.8.8/32" ]
    )

    assert_equal "loopback", provider.lookup("127.0.0.1").scope
    assert_equal "private", provider.lookup("10.1.2.3").scope
    assert_equal "private", provider.lookup("192.168.1.5").scope
    assert_equal "reserved", provider.lookup("198.51.100.77").scope
    assert_equal "loopback", provider.lookup("::1").scope
    assert_equal "private", provider.lookup("fd12:3456::1").scope
    assert_equal "public", provider.lookup("2606:4700:4700::1111").scope

    allowed = provider.lookup("44.201.231.123")
    assert_equal "public", allowed.scope
    assert_equal 0, allowed.abuse_score
    assert_includes allowed.tags, "allowlisted"
    assert_equal "clean", allowed.risk_level

    blocked = provider.lookup("8.8.8.8")
    assert_equal 100, blocked.abuse_score
    assert_includes blocked.tags, "blocklisted"
    assert_equal "critical", blocked.risk_level
  end

  test "Rdap parses RDAP JSON payload and skips private IPs" do
    provider = Sentinel::IpIntel::Rdap.new(reverse_dns: false)
    sample = {
      "name" => "AT-88-Z",
      "country" => "US",
      "cidr0_cidrs" => [ { "v4prefix" => "44.192.0.0", "length" => 11 } ],
      "entities" => [
        {
          "roles" => [ "registrant" ],
          "vcardArray" => [
            "vcard",
            [ [ "fn", {}, "text", "Amazon Technologies Inc." ] ]
          ]
        }
      ]
    }

    called = false
    provider.define_singleton_method(:get_json) do |_url, **_opts|
      called = true
      sample
    end

    # Private IP should not hit network
    private_res = provider.lookup("10.0.0.5")
    refute called
    assert_equal "private", private_res.scope

    # Public IP parses RDAP response
    res = provider.lookup("44.201.231.123")
    assert called
    assert_equal "US", res.country_code
    assert_equal "44.192.0.0/11", res.network
    assert_equal "Amazon Technologies Inc.", res.org
    assert_includes res.tags, "hosting"
    assert_includes res.sources, "Rdap"
  end

  test "AbuseIpdb parses v2 check payload" do
    provider = Sentinel::IpIntel::AbuseIpdb.new(api_key: "secret")
    sample = {
      "data" => {
        "ipAddress" => "44.201.231.123",
        "countryCode" => "US",
        "isp" => "Amazon.com, Inc.",
        "usageType" => "Data Center/Web Hosting/Transit",
        "domain" => "amazonaws.com",
        "hostnames" => [ "ec2-44-201-231-123.compute-1.amazonaws.com" ],
        "isTor" => true,
        "isWhitelisted" => false,
        "abuseConfidenceScore" => 82,
        "totalReports" => 19,
        "lastReportedAt" => "2026-12-14T20:00:00+00:00"
      }
    }
    provider.define_singleton_method(:get_json) { |_url, **_opts| sample }

    res = provider.lookup("44.201.231.123")
    assert_equal 82, res.abuse_score
    assert_equal 19, res.reports_count
    assert_equal "critical", res.risk_level
    assert_equal "Amazon.com, Inc.", res.isp
    assert_equal "ec2-44-201-231-123.compute-1.amazonaws.com", res.hostname
    assert_includes res.tags, "tor"
    assert_includes res.tags, "hosting"
  end

  test "Ipinfo parses geo, ASN/org, and privacy flags" do
    provider = Sentinel::IpIntel::Ipinfo.new(token: "tok")
    sample = {
      "ip" => "44.201.231.123",
      "hostname" => "ec2-44-201-231-123.compute-1.amazonaws.com",
      "city" => "Ashburn",
      "region" => "Virginia",
      "country" => "US",
      "org" => "AS14618 Amazon.com, Inc.",
      "privacy" => { "vpn" => false, "proxy" => true, "tor" => false, "hosting" => true }
    }
    provider.define_singleton_method(:get_json) { |_url, **_opts| sample }

    res = provider.lookup("44.201.231.123")
    assert_equal "Ashburn, Virginia, US", res.location
    assert_equal "AS14618", res.asn
    assert_equal "Amazon.com, Inc.", res.org
    assert_includes res.tags, "proxy"
    assert_includes res.tags, "hosting"
  end

  test "Composite merges multiple providers and survives individual failures" do
    p1 = ->(_ip) { { country_code: "US", org: "AWS", tags: [ "hosting" ], sources: [ "P1" ] } }
    p2 = ->(_ip) { raise "upstream timeout" }
    p3 = ->(_ip) { { abuse_score: 55, reports_count: 7, tags: [ "scanner" ], sources: [ "P3" ] } }

    Sentinel.config.ip_intel_provider = [ p1, p2, p3 ]
    res = Sentinel.lookup_ip("44.201.231.123")

    assert_equal "US", res.country_code
    assert_equal "AWS", res.org
    assert_equal 55, res.abuse_score
    assert_equal "high", res.risk_level
    assert_equal %w[hosting scanner], res.tags
    assert_nil res.error
  end

  test "lookup caches results and supports forced refresh" do
    calls = 0
    Sentinel.config.ip_intel_provider = lambda do |_ip|
      calls += 1
      { org: "Lookup ##{calls}", sources: [ "Custom" ] }
    end

    first = Sentinel.lookup_ip("44.201.231.123")
    second = Sentinel.lookup_ip("44.201.231.123")
    assert_equal 1, calls
    assert_equal "Lookup #1", first.org
    assert_equal "Lookup #1", second.org

    refreshed = Sentinel.lookup_ip("44.201.231.123", refresh: true)
    assert_equal 2, calls
    assert_equal "Lookup #2", refreshed.org
  end

  test "cached returns nil on cache miss without invoking provider, and returns cached result after lookup" do
    calls = 0
    Sentinel.config.ip_intel_provider = lambda do |_ip|
      calls += 1
      { org: "AWS", sources: [ "Custom" ] }
    end

    assert_nil Sentinel::IpIntel.cached("44.201.231.123")
    assert_equal 0, calls

    # Private IPs still resolve immediately without hitting the provider
    private_res = Sentinel::IpIntel.cached("10.0.0.1")
    assert_equal "private", private_res.scope
    assert_equal 0, calls

    # After lookup, cached returns the stored result without calling the provider
    Sentinel.lookup_ip("44.201.231.123")
    assert_equal 1, calls

    hit = Sentinel::IpIntel.cached("44.201.231.123")
    assert_equal "AWS", hit.org
    assert_equal 1, calls
  end

  test "lookup returns nil for invalid IP or when disabled" do
    assert_nil Sentinel.lookup_ip("not-an-ip")
    assert_nil Sentinel.lookup_ip("")

    Sentinel.config.ip_intel_provider = :none
    assert_nil Sentinel.lookup_ip("44.201.231.123")
  end

  test "Processor enriches events with metadata.ip_intel when enabled so rules can match on it" do
    Sentinel.config.enrich_events_with_ip_intel = true
    Sentinel.config.ip_intel_provider = lambda do |_ip|
      { country_code: "RU", abuse_score: 88, tags: [ "tor", "hosting" ], sources: [ "TestIntel" ] }
    end

    rule = Sentinel::Rule.create!(
      name: "High risk Tor login",
      severity: "critical",
      event_name: "auth.login",
      threshold: 1,
      group_by: "ip",
      conditions: {
        "match" => "all",
        "conditions" => [
          { "field" => "metadata.ip_intel.abuse_score", "operator" => "gte", "value" => "75" },
          { "field" => "metadata.ip_intel.tags", "operator" => "contains", "value" => "tor" }
        ]
      }
    )

    alerts = Sentinel::Processor.call([
      Sentinel::Event.new(name: "auth.login", ip: "44.201.231.123", outcome: "failure")
    ])

    assert_equal 1, alerts.size
    assert_equal rule.id, alerts.first.rule_id
    stored = Sentinel::EventRecord.last
    assert_equal 88, stored.metadata.dig("ip_intel", "abuse_score")
    assert_equal "critical", stored.metadata.dig("ip_intel", "risk_level")
    assert_equal "RU", stored.metadata.dig("ip_intel", "country_code")
  end
end
