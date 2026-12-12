module Sentinel
  module IpIntel
    # Zero-network IP classifier using stdlib IPAddr, with optional local
    # allowlist/blocklist CIDR matching and optional reverse DNS lookup.
    class Local < Base
      IPV4_RANGES = [
        [ IPAddr.new("127.0.0.0/8"), "loopback" ],
        [ IPAddr.new("10.0.0.0/8"), "private" ],
        [ IPAddr.new("172.16.0.0/12"), "private" ],
        [ IPAddr.new("192.168.0.0/16"), "private" ],
        [ IPAddr.new("169.254.0.0/16"), "link_local" ],
        [ IPAddr.new("100.64.0.0/10"), "private" ],
        [ IPAddr.new("224.0.0.0/4"), "multicast" ],
        [ IPAddr.new("0.0.0.0/8"), "reserved" ],
        [ IPAddr.new("192.0.2.0/24"), "reserved" ],
        [ IPAddr.new("198.51.100.0/24"), "reserved" ],
        [ IPAddr.new("203.0.113.0/24"), "reserved" ],
        [ IPAddr.new("240.0.0.0/4"), "reserved" ]
      ].freeze

      IPV6_RANGES = [
        [ IPAddr.new("::1/128"), "loopback" ],
        [ IPAddr.new("::/128"), "reserved" ],
        [ IPAddr.new("fc00::/7"), "private" ],
        [ IPAddr.new("fe80::/10"), "link_local" ],
        [ IPAddr.new("ff00::/8"), "multicast" ],
        [ IPAddr.new("2001:db8::/32"), "reserved" ]
      ].freeze

      def initialize(allowlist: [], blocklist: [], reverse_dns: false)
        @allowlist = compile_cidrs(allowlist)
        @blocklist = compile_cidrs(blocklist)
        @reverse_dns = reverse_dns
      end

      def lookup_private?
        true
      end

      def lookup(ip)
        addr = IPAddr.new(ip.to_s.strip)
        version = addr.ipv4? ? 4 : 6
        scope = classify(addr)
        tags = []
        tags << scope unless scope == "public"

        abuse_score = nil
        if matches_any?(@blocklist, addr)
          tags << "blocklisted"
          abuse_score = 100
        elsif matches_any?(@allowlist, addr)
          tags << "allowlisted"
          abuse_score = 0
        end

        hostname = @reverse_dns ? resolve_hostname(addr.to_s) : nil

        Result.new(
          ip: addr.to_s,
          version: version,
          scope: scope,
          hostname: hostname,
          abuse_score: abuse_score,
          tags: tags,
          sources: [ name ]
        )
      end

      def self.classify(ip)
        addr = ip.is_a?(IPAddr) ? ip : IPAddr.new(ip.to_s.strip)
        ranges = addr.ipv4? ? IPV4_RANGES : IPV6_RANGES
        match = ranges.find { |range, _| range.include?(addr) }
        match ? match.last : "public"
      end

      private

      def classify(addr)
        self.class.classify(addr)
      end

      def compile_cidrs(entries)
        Array(entries).filter_map do |entry|
          entry.is_a?(IPAddr) ? entry : IPAddr.new(entry.to_s.strip)
        rescue IPAddr::InvalidAddressError
          nil
        end
      end

      def matches_any?(cidrs, addr)
        cidrs.any? { |cidr| cidr.family == addr.family && cidr.include?(addr) }
      end
    end
  end
end
