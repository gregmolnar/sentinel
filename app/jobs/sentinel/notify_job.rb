module Sentinel
  class NotifyJob < ApplicationJob
    def perform(alert_id)
      alert = Sentinel::Alert.find_by(id: alert_id)
      return unless alert

      Sentinel.config.notifiers.each do |notifier|
        notifier.call(alert)
      rescue => e
        Sentinel.logger.error("[Sentinel] notifier #{notifier.class.name} failed for alert ##{alert.id}: #{e.class}: #{e.message}")
      end
    end
  end
end
