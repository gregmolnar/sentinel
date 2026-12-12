module Sentinel
  # Deletes raw events past config.retention and, if configured, closed alerts
  # past config.alert_retention. Schedule it daily (e.g. config/recurring.yml).
  class PruneJob < ApplicationJob
    def perform
      if Sentinel.config.retention
        Sentinel.event_store.prune(before: Sentinel.config.retention.ago)
      end

      if Sentinel.config.alert_retention
        Sentinel::Alert.where(status: %w[resolved false_positive])
                       .where(resolved_at: ...Sentinel.config.alert_retention.ago)
                       .in_batches.destroy_all
      end
    end
  end
end
