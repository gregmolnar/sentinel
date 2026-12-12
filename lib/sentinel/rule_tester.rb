module Sentinel
  # Dry-runs a rule against stored events or a hand-written sample event.
  class RuleTester
    RecentResult = Struct.new(:scanned, :matched, :groups, :samples, keyword_init: true) do
      def triggering_groups
        groups.select { |g| g[:would_trigger] }
      end
    end

    SampleResult = Struct.new(:event, :name_matched, :explanation, :matched, keyword_init: true)

    def initialize(rule)
      @rule = rule
    end

    def against_recent(limit: 2_000)
      store = Sentinel.event_store
      return nil unless store.searchable?

      name_filter = @rule.event_name.to_s.include?(",") ? nil : @rule.event_name.presence
      events = store.search(name: name_filter, limit: limit)
      matched = events.select { |e| @rule.matches?(e) }

      groups = matched.group_by { |e| @rule.group_value(e) }.map do |value, evs|
        peak = peak_in_window(evs.map(&:occurred_at), @rule.window_seconds.to_i)
        { value: value, count: evs.size, peak: peak, would_trigger: peak >= @rule.threshold }
      end.sort_by { |g| [ g[:would_trigger] ? 0 : 1, -g[:peak] ] }

      RecentResult.new(scanned: events.size, matched: matched.size, groups: groups.first(25), samples: matched.first(10))
    end

    def against_event(event)
      name_matched = @rule.matches_event_name?(event.name)
      explanation = Conditions.explain(@rule.conditions, event)
      SampleResult.new(event: event, name_matched: name_matched, explanation: explanation,
                       matched: name_matched && explanation[:result])
    end

    private

    # Largest number of events that fall within any window of the given size.
    def peak_in_window(times, window)
      sorted = times.map(&:to_f).sort
      best = 0
      left = 0
      sorted.each_with_index do |t, right|
        left += 1 while t - sorted[left] > window
        best = [ best, right - left + 1 ].max
      end
      best
    end
  end
end
