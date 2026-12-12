module Sentinel
  module IpIntel
    # Combines multiple IP intelligence providers in order, merging their results.
    #
    #   Sentinel::IpIntel::Composite.new([
    #     Sentinel::IpIntel::Ipinfo.new(token: ENV["IPINFO_TOKEN"]),
    #     Sentinel::IpIntel::AbuseIpdb.new(api_key: ENV["ABUSEIPDB_API_KEY"])
    #   ])
    class Composite < Base
      attr_reader :providers

      def initialize(providers)
        @providers = Array(providers).compact
      end

      def lookup_private?
        providers.any? { |p| p.respond_to?(:lookup_private?) && p.lookup_private? }
      end

      def lookup(ip)
        result = Local.new.lookup(ip)
        errors = []

        providers.each do |provider|
          next if result.private? && !(provider.respond_to?(:lookup_private?) && provider.lookup_private?)

          partial = IpIntel.invoke_provider(provider, result.ip)
          result = result.merge(partial) if partial
        rescue => e
          label = provider.respond_to?(:name) ? provider.name : provider.class.name
          Sentinel.logger.warn("[Sentinel] IP intel provider #{label} failed for #{result.ip}: #{e.class}: #{e.message}")
          errors << "#{label}: #{e.message}"
        end

        result.error = errors.join("; ") if errors.any? && result.sources == [ "Local" ]
        result
      end
    end
  end
end
