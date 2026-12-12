module Sentinel
  module IpIntel
    # AbuseIPDB v2 API provider (https://docs.abuseipdb.com/#check-endpoint).
    #
    #   Sentinel::IpIntel::AbuseIpdb.new(api_key: ENV["ABUSEIPDB_API_KEY"])
    class AbuseIpdb < Base
      ENDPOINT = "https://api.abuseipdb.com/api/v2/check"

      def initialize(api_key:, max_age_in_days: 90, open_timeout: DEFAULT_OPEN_TIMEOUT, read_timeout: DEFAULT_READ_TIMEOUT)
        @api_key = api_key
        @max_age_in_days = max_age_in_days
        @open_timeout = open_timeout
        @read_timeout = read_timeout
      end

      def lookup(ip)
        local = Local.new.lookup(ip)
        return local if local.private?

        query = URI.encode_www_form(ipAddress: local.ip, maxAgeInDays: @max_age_in_days)
        body = get_json(
          "#{ENDPOINT}?#{query}",
          headers: { "Key" => @api_key.to_s },
          open_timeout: @open_timeout,
          read_timeout: @read_timeout
        )
        data = body["data"] || {}

        tags = []
        tags << "tor" if data["isTor"]
        tags << "whitelisted" if data["isWhitelisted"]
        usage = data["usageType"].to_s
        tags << "hosting" if usage.match?(/data\s*center|web\s*hosting|transit/i)
        tags << "proxy" if usage.match?(/proxy|vpn|anonym/i)

        local.merge(Result.new(
          ip: local.ip,
          country_code: data["countryCode"].presence,
          isp: data["isp"].presence,
          org: data["isp"].presence,
          hostname: Array(data["hostnames"]).first.presence || data["domain"].presence,
          abuse_score: data["abuseConfidenceScore"],
          reports_count: data["totalReports"],
          last_reported_at: data["lastReportedAt"].presence,
          usage_type: usage.presence,
          tags: tags,
          sources: [ name ]
        ))
      end
    end
  end
end
