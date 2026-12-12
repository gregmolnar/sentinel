module Sentinel
  module Notifiers
    # A notifier receives a Sentinel::Alert when it is opened (or re-notified).
    # Anything responding to #call(alert) works, including a lambda.
    class Base
      def call(_alert)
        raise NotImplementedError
      end

      def name
        self.class.name.demodulize
      end

      private

      def alert_url(alert)
        base = Sentinel.config.ui_base_url
        return nil if base.blank?

        "#{base.chomp("/")}/alerts/#{alert.id}"
      end

      def payload(alert)
        alert.as_payload.merge("url" => alert_url(alert)).compact
      end

      def post_json(url, body, headers: {})
        uri = URI(url)
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == "https"
        http.open_timeout = 5
        http.read_timeout = 5
        request = Net::HTTP::Post.new(uri.request_uri, { "Content-Type" => "application/json" }.merge(headers))
        request.body = JSON.generate(body)
        response = http.request(request)
        raise Sentinel::Error, "#{name} returned HTTP #{response.code}" unless response.is_a?(Net::HTTPSuccess)

        response
      end
    end
  end
end
