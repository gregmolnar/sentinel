module Sentinel
  module EventStore
    # Keeps nothing. Detection still works; only the event explorer is unavailable.
    class Null < Base
      def write(_events)
        true
      end
    end
  end
end
