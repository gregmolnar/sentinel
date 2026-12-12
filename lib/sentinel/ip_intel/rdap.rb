module Sentinel
  module IpIntel
    # Zero-key provider using public RDAP (rdap.org) + optional reverse DNS.
    # Extracts network CIDR, country, owning organization, and basic hosting tags.
    class Rdap < Base
      ENDPOINT = "https://rdap.org/ip/%<ip>s"
      HOSTING_PATTERN = /\b(amazon|aws|google\s*cloud|microsoft|azure|digitalocean|hetzner|ovh|linode|akamai|vultr|cloudflare|oracle\s*cloud|fastly|scaleway|contabo|leaseweb|choopa)\b/i

      def initialize(endpoint: ENDPOINT, reverse_dns: true, open_timeout: DEFAULT_OPEN_TIMEOUT, read_timeout: DEFAULT_READ_TIMEOUT)
        @endpoint = endpoint
        @reverse_dns = reverse_dns
        @open_timeout = open_timeout
        @read_timeout = read_timeout
      end

      def lookup(ip)
        local = Local.new.lookup(ip)
        return local if local.private?

        data = get_json(
          format(@endpoint, ip: URI.encode_uri_component(local.ip)),
          open_timeout: @open_timeout,
          read_timeout: @read_timeout
        )

        org = extract_org(data)
        network = extract_network(data)
        country_code = data["country"].to_s.upcase.presence
        hostname = @reverse_dns ? resolve_hostname(local.ip) : nil

        tags = []
        tags << "hosting" if hosting_match?(org, hostname, data["name"])

        local.merge(Result.new(
          ip: local.ip,
          hostname: hostname,
          country_code: country_code,
          org: org,
          network: network,
          tags: tags,
          sources: [ name ]
        ))
      end

      private

      def extract_network(data)
        cidrs = Array(data["cidr0_cidrs"])
        if (first = cidrs.first).is_a?(Hash)
          prefix = first["v4prefix"] || first["v6prefix"]
          length = first["length"]
          return "#{prefix}/#{length}" if prefix && length
        end

        if data["startAddress"].present? && data["endAddress"].present?
          "#{data["startAddress"]} - #{data["endAddress"]}"
        end
      end

      def extract_org(data)
        entities = Array(data["entities"])
        preferred = entities.find { |e| (Array(e["roles"]) & %w[registrant administrative technical]).any? } || entities.first
        vcard_fn(preferred) || data["name"].presence
      end

      def vcard_fn(entity)
        return nil unless entity.is_a?(Hash)

        vcard = entity["vcardArray"]
        return nil unless vcard.is_a?(Array) && vcard[1].is_a?(Array)

        fn = vcard[1].find { |entry| entry.is_a?(Array) && entry[0] == "fn" }
        fn&.[](3).to_s.strip.presence
      end

      def hosting_match?(*values)
        values.compact.any? { |v| HOSTING_PATTERN.match?(v.to_s) }
      end
    end
  end
end
