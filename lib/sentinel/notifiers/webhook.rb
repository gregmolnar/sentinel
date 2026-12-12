module Sentinel
  module Notifiers
    # POSTs the alert as JSON to any endpoint.
    #
    #   Sentinel::Notifiers::Webhook.new(url: "https://example.com/hooks/sentinel",
    #                                    headers: { "Authorization" => "Bearer ..." })
    class Webhook < Base
      def initialize(url:, headers: {}, min_severity: nil)
        @url = url
        @headers = headers
        @min_severity = min_severity
      end

      def call(alert)
        return unless Sentinel::Alert.severity_at_least?(alert.severity, @min_severity)

        post_json(@url, payload(alert), headers: @headers)
      end
    end
  end
end
