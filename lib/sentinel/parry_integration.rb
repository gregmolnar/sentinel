module Sentinel
  # Optional integration with the `parry` gem (https://github.com/gregmolnar/parry).
  # When Parry is loaded in the host application, Sentinel can check whether an IP
  # is already blocked and permanently block hosts through Parry's blocklist.
  module ParryIntegration
    DEFAULT_REASON = "blocked by sentinel"

    class << self
      def available?
        defined?(::Parry) &&
          defined?(::Parry::Rule) &&
          ::Parry.respond_to?(:store)
      end

      def rule_set
        return nil unless available?

        if ::Parry.respond_to?(:adapter) && ::Parry.adapter.respond_to?(:sync!)
          ::Parry.adapter.sync!
        else
          ::Parry.store.rule_set
        end
      rescue => e
        Sentinel.logger.warn("[Sentinel] Parry rule_set lookup failed: #{e.class}: #{e.message}")
        nil
      end

      def blocked?(ip, rule_set: nil)
        return false unless available? && ip.present?

        rs = rule_set || self.rule_set
        return false unless rs

        ip_str = ip.to_s
        rs.blocklisted?(ip_str) || (rs.respond_to?(:caught?) && rs.caught?(ip_str))
      rescue => e
        Sentinel.logger.warn("[Sentinel] Parry blocked? check failed for #{ip}: #{e.class}: #{e.message}")
        false
      end

      def block!(ip, reason: DEFAULT_REASON)
        raise Sentinel::Error, "Parry is not available" unless available?

        normalized = Sentinel::IpIntel.normalize_ip(ip)
        raise Sentinel::Error, "Invalid IP address" if normalized.blank?

        if (rs = rule_set) && rs.blocklisted?(normalized)
          return rs.blocklist_rule_for(normalized)
        end

        rule = ::Parry::Rule.new(
          kind: "blocklist",
          value: normalized,
          name: reason.presence || DEFAULT_REASON
        )

        unless ::Parry.store.save(rule)
          message = rule.respond_to?(:errors) ? rule.errors.full_messages.to_sentence : nil
          raise Sentinel::Error, message.presence || "Could not save Parry blocklist rule"
        end

        if ::Parry.respond_to?(:adapter) && ::Parry.adapter.respond_to?(:sync!)
          ::Parry.adapter.sync!(force: true)
        end

        rule
      end
    end
  end
end
