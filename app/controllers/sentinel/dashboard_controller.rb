module Sentinel
  class DashboardController < ApplicationController
    def show
      @by_severity = Sentinel::Alert.by_severity
      @open_count = @by_severity.values.sum
      @recent_alerts = Sentinel::Alert.live.active.recent_first.limit(10)
      @rules_enabled = Sentinel::Rule.enabled.count
      @rules_total = Sentinel::Rule.count
      @rules_dry_run = Sentinel::Rule.enabled.where(dry_run: true).count
      @stats = Sentinel.event_store.stats(since: 24.hours.ago) || {}
      @alerts_24h = Sentinel::Alert.live.where(first_seen_at: 24.hours.ago..).count
    end
  end
end
