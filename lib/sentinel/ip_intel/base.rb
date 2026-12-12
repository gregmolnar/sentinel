module Sentinel
  module IpIntel
    # Base class for IP intelligence / reputation providers.
    # Subclasses implement #lookup(ip) returning a Sentinel::IpIntel::Result (or Hash).
    class Base
      DEFAULT_OPEN_TIMEOUT = 3
      DEFAULT_READ_TIMEOUT = 5
      MAX_REDIRECTS = 3

      def lookup(_ip)
        raise NotImplementedError
      end

      def name
        self.class.name.demodulize
      end

      # By default external providers are skipped for private/loopback/reserved IPs.
      def lookup_private?
        false
      end

      private

      def get_json(url, headers: {}, open_timeout: DEFAULT_OPEN_TIMEOUT, read_timeout: DEFAULT_READ_TIMEOUT, limit: MAX_REDIRECTS)
        raise Sentinel::Error, "#{name}: too many redirects" if limit < 0

        uri = URI(url)
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == "https"
        http.open_timeout = open_timeout
        http.read_timeout = read_timeout

        request = Net::HTTP::Get.new(uri.request_uri, {
          "Accept" => "application/json",
          "User-Agent" => "Sentinel/#{Sentinel::VERSION}"
        }.merge(headers))
        response = http.request(request)

        if response.is_a?(Net::HTTPRedirection) && response["location"].present?
          location = URI.join(uri, response["location"]).to_s
          return get_json(location, headers: headers, open_timeout: open_timeout, read_timeout: read_timeout, limit: limit - 1)
        end

        raise Sentinel::Error, "#{name} returned HTTP #{response.code}" unless response.is_a?(Net::HTTPSuccess)

        JSON.parse(response.body)
      end

      def resolve_hostname(ip, timeout: 2)
        resolver = Resolv::DNS.new
        resolver.timeouts = timeout
        resolver.getname(ip).to_s
      rescue Resolv::ResolvError, StandardError
        nil
      ensure
        resolver&.close
      end
    end
  end
end
