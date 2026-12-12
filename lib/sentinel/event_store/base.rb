module Sentinel
  module EventStore
    # Event stores decide where raw events live. Rules, alerts and counters
    # never depend on them, so swapping storage never changes detection.
    #
    # Implement #write to persist. Implement #search / #find / #prune and
    # return true from #searchable? to light up the event explorer, the rule
    # tester and "related events" on alerts.
    class Base
      def write(_events)
        raise NotImplementedError
      end

      def searchable?
        false
      end

      # filters: name, ip, actor, path, field, value, since, before_id, limit
      def search(**_filters)
        []
      end

      def find(_id)
        nil
      end

      def prune(before:)
        0
      end

      # Aggregates for the dashboard. Return {} when unsupported.
      def stats(since:)
        {}
      end
    end
  end
end
