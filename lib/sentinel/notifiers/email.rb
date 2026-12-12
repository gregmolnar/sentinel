module Sentinel
  module Notifiers
    # Sends an email through the host application's ActionMailer setup.
    #
    #   Sentinel::Notifiers::Email.new(to: "security@example.com", from: "sentinel@example.com")
    class Email < Base
      def initialize(to:, from: nil, min_severity: nil)
        @to = to
        @from = from
        @min_severity = min_severity
      end

      def call(alert)
        return unless Sentinel::Alert.severity_at_least?(alert.severity, @min_severity)

        Sentinel::AlertMailer.with(alert: alert, to: @to, from: @from, url: alert_url(alert)).alert.deliver_now
      end
    end
  end
end
