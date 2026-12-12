module Sentinel
  module IpIntel
    CACHE_KEY_PREFIX = "sentinel:ip_intel:v1:"

    class << self
      def valid_ip?(value)
        return false if value.blank?

        IPAddr.new(value.to_s.strip)
        true
      rescue IPAddr::InvalidAddressError
        false
      end

      def normalize_ip(value)
        return nil if value.blank?

        IPAddr.new(value.to_s.strip).to_s
      rescue IPAddr::InvalidAddressError
        nil
      end

      def lookup(ip, refresh: false)
        normalized = normalize_ip(ip)
        return nil unless normalized

        provider = Sentinel.config.ip_intel_provider
        return nil unless provider

        key = "#{CACHE_KEY_PREFIX}#{normalized}"
        store = cache_store
        ttl = Sentinel.config.ip_intel_cache_ttl

        if !refresh && store && ttl.to_i.positive?
          cached = store.read(key)
          return Result.from_h(cached) if cached.is_a?(Hash)
        end

        result = fetch_from_provider(provider, normalized)
        if result && result.error.blank? && store && ttl.to_i.positive?
          store.write(key, result.to_h, expires_in: ttl)
        end
        result
      end

      # Returns cached IP intelligence without making any network requests.
      # For private/reserved IPs or the offline :local provider (without reverse DNS),
      # returns the local classification immediately.
      def cached(ip)
        normalized = normalize_ip(ip)
        return nil unless normalized

        provider = Sentinel.config.ip_intel_provider
        return nil unless provider

        store = cache_store
        if store
          hit = store.read("#{CACHE_KEY_PREFIX}#{normalized}")
          return Result.from_h(hit) if hit.is_a?(Hash)
        end

        local = Local.new.lookup(normalized)
        if local.private? && !(provider.respond_to?(:lookup_private?) && provider.lookup_private?)
          return local
        end
        if provider.is_a?(Local) && !provider.instance_variable_get(:@reverse_dns)
          return provider.lookup(normalized)
        end

        nil
      end

      def invoke_provider(provider, ip)
        raw = if provider.respond_to?(:lookup)
                provider.lookup(ip)
              elsif provider.respond_to?(:call)
                provider.call(ip)
              else
                raise ArgumentError, "IP intel provider must respond to #lookup or #call"
              end
        return nil if raw.nil?

        raw.is_a?(Result) ? raw : Result.from_h(raw.merge(ip: ip))
      end

      private

      def cache_store
        Sentinel.config.ip_intel_cache_store
      end

      def fetch_from_provider(provider, ip)
        local = Local.new.lookup(ip)
        if local.private? && !(provider.respond_to?(:lookup_private?) && provider.lookup_private?)
          return local
        end

        result = invoke_provider(provider, ip)
        result ? local.merge(result) : local
      rescue => e
        Sentinel.logger.warn("[Sentinel] IP intel lookup failed for #{ip}: #{e.class}: #{e.message}")
        local ||= Local.new.lookup(ip)
        local.error = e.message
        local
      end
    end
  end
end
