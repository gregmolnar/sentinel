module Sentinel
  # Persists events (if configured) and runs them through every enabled rule.
  class Processor
    def self.call(events)
      new.call(events)
    end

    def call(events)
      events = Array(events).map { |e| e.is_a?(Event) ? e : Event.from_h(e) }
      return [] if events.empty?

      enrich_ip_intel(events) if Sentinel.config.enrich_events_with_ip_intel
      persist(events)

      rules = RuleSet.current
      alerts = []
      events.each do |event|
        rules.each do |rule|
          alert = evaluate(rule, event)
          alerts << alert if alert
        rescue => e
          Sentinel.logger.error("[Sentinel] rule ##{rule.id} failed: #{e.class}: #{e.message}")
        end
      end
      alerts.uniq
    end

    def evaluate(rule, event)
      return unless rule.matches?(event)

      group_value = rule.group_value(event)
      estimate = Counter.hit(rule, group_value, at: event.occurred_at)
      return if estimate < rule.threshold

      AlertRecorder.record(rule, group_value, event, estimate)
    end

    private

    def persist(events)
      to_store = events.select { |e| Sentinel.config.persist?(e) }
      Sentinel.event_store.write(to_store) if to_store.any?
    rescue => e
      Sentinel.logger.error("[Sentinel] event store write failed: #{e.class}: #{e.message}")
    end

    def enrich_ip_intel(events)
      events.each do |event|
        next if event.ip.blank? || event.metadata.key?("ip_intel")

        info = IpIntel.lookup(event.ip)
        event.metadata["ip_intel"] = info.to_event_metadata if info
      rescue => e
        Sentinel.logger.warn("[Sentinel] IP intel enrichment failed for #{event.ip}: #{e.class}: #{e.message}")
      end
    end
  end
end
