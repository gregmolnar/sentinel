module Sentinel
  module Notifiers
    class Log < Base
      def call(alert)
        Sentinel.logger.warn(
          "[Sentinel] #{alert.severity.upcase} alert ##{alert.id}: #{alert.title} (#{alert.event_count} events)"
        )
      end
    end
  end
end
