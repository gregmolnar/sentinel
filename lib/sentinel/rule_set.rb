module Sentinel
  # Caches the enabled rules in-process and reloads them when the rules
  # table changes, so edits in the UI take effect without a restart.
  module RuleSet
    @mutex = Mutex.new
    @rules = nil
    @signature = nil
    @checked_at = nil

    class << self
      def current
        @mutex.synchronize do
          now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          if @rules.nil? || @checked_at.nil? || now - @checked_at >= Sentinel.config.rule_cache_ttl.to_f
            signature = Sentinel::Rule.signature
            if signature != @signature || @rules.nil?
              @rules = Sentinel::Rule.enabled.order(:id).to_a.each(&:readonly!)
              @signature = signature
            end
            @checked_at = now
          end
          @rules
        end
      end

      def reset!
        @mutex.synchronize do
          @rules = nil
          @signature = nil
          @checked_at = nil
        end
      end
    end
  end
end
