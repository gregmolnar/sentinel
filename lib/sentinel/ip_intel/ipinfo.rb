module Sentinel
  module IpIntel
    # IPinfo provider (https://ipinfo.io). Works without a token for basic
    # rate-limited lookups or with a token for higher limits and privacy flags.
    #
    #   Sentinel::IpIntel::Ipinfo.new(token: ENV["IPINFO_TOKEN"])
    class Ipinfo < Base
      ENDPOINT = "https://ipinfo.io/%<ip>s/json"

      def initialize(token: nil, open_timeout: DEFAULT_OPEN_TIMEOUT, read_timeout: DEFAULT_READ_TIMEOUT)
        @token = token
        @open_timeout = open_timeout
        @read_timeout = read_timeout
      end

      def lookup(ip)
        local = Local.new.lookup(ip)
        return local if local.private?

        headers = @token.present? ? { "Authorization" => "Bearer #{@token}" } : {}
        data = get_json(
          format(ENDPOINT, ip: URI.encode_uri_component(local.ip)),
          headers: headers,
          open_timeout: @open_timeout,
          read_timeout: @read_timeout
        )

        asn, org = parse_org(data["org"])
        tags = []
        if data["privacy"].is_a?(Hash)
          %w[vpn proxy tor relay hosting].each do |flag|
            tags << flag if data["privacy"][flag]
          end
        end
        tags << "anycast" if data["anycast"]

        local.merge(Result.new(
          ip: local.ip,
          hostname: data["hostname"].presence,
          city: data["city"].presence,
          region: data["region"].presence,
          country_code: data["country"].presence,
          asn: asn,
          org: org,
          tags: tags,
          sources: [ name ]
        ))
      end

      private

      def parse_org(raw)
        return [ nil, nil ] if raw.blank?

        if (match = raw.to_s.match(/\A(AS\d+)\s+(.+)\z/i))
          [ match[1].upcase, match[2].strip ]
        else
          [ nil, raw.to_s.strip ]
        end
      end
    end
  end
end
