module Sentinel
  module Collectors
    # Turns errors reported through Rails.error (Rails.error.handle / report,
    # and exceptions reported by the Rails executor) into "app.error" events.
    class Errors
      def self.install
        return unless defined?(Rails) && Rails.respond_to?(:error)
        return if @installed

        Rails.error.subscribe(new)
        @installed = true
      end

      def report(error, handled:, severity: nil, context: {}, source: nil, **)
        return if error.instance_variable_get(:@__sentinel_reported)
        return if Thread.current[:sentinel_reporting]

        Thread.current[:sentinel_reporting] = true
        error.instance_variable_set(:@__sentinel_reported, true) unless error.frozen?
        Sentinel.track(
          "app.error",
          outcome: "failure",
          metadata: {
            "error_class" => error.class.name,
            "message" => error.message.to_s.first(500),
            "handled" => handled,
            "severity" => severity&.to_s,
            "source" => source
          }.compact
        )
      rescue StandardError
        nil
      ensure
        Thread.current[:sentinel_reporting] = false
      end
    end
  end
end
