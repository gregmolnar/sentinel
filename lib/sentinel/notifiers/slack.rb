module Sentinel
  module Notifiers
    # Posts to a Slack incoming webhook.
    #
    #   Sentinel::Notifiers::Slack.new(webhook_url: ENV["SLACK_SECURITY_WEBHOOK"], min_severity: "medium")
    class Slack < Base
      EMOJI = { "info" => ":information_source:", "low" => ":large_blue_circle:", "medium" => ":large_orange_circle:",
                "high" => ":red_circle:", "critical" => ":rotating_light:" }.freeze

      def initialize(webhook_url:, min_severity: nil, channel: nil)
        @webhook_url = webhook_url
        @min_severity = min_severity
        @channel = channel
      end

      def call(alert)
        return unless Sentinel::Alert.severity_at_least?(alert.severity, @min_severity)

        url = alert_url(alert)
        title = url ? "<#{url}|#{alert.title}>" : alert.title
        text = "#{EMOJI[alert.severity]} *#{alert.severity.upcase}* #{title}\n" \
               "#{alert.event_count} matching event(s) since #{alert.first_seen_at.utc.iso8601}"
        body = { text: text }
        body[:channel] = @channel if @channel
        post_json(@webhook_url, body)
      end
    end
  end
end
