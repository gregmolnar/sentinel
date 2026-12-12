module Sentinel
  # Records create/update/destroy of a model as "model.created" / "model.updated" / "model.destroyed".
  #
  #   class User < ApplicationRecord
  #     include Sentinel::Audited
  #     sentinel_audit only: %i[email admin role]
  #   end
  #
  # Values of attributes matching config.filter_parameters are masked.
  module Audited
    extend ActiveSupport::Concern

    class_methods do
      def sentinel_audit(on: %i[create update destroy], only: nil, except: [])
        class_attribute :sentinel_audit_options, instance_writer: false
        self.sentinel_audit_options = { only: only&.map(&:to_s), except: Array(except).map(&:to_s) + %w[updated_at created_at] }

        after_create_commit { sentinel_record_audit("created") } if on.include?(:create)
        after_update_commit { sentinel_record_audit("updated") } if on.include?(:update)
        after_destroy_commit { sentinel_record_audit("destroyed") } if on.include?(:destroy)
      end
    end

    private

    def sentinel_record_audit(action)
      changes = sentinel_audited_changes(action)
      return if action == "updated" && changes.empty?

      Sentinel.track(
        "model.#{action}",
        metadata: {
          "model" => self.class.name,
          "record_id" => id&.to_s,
          "record_label" => Sentinel::Actor.label_for(self),
          "changes" => changes,
          "changed" => changes.keys
        }.compact
      )
    rescue => e
      Sentinel.logger.error("[Sentinel] audit failed for #{self.class.name}##{id}: #{e.class}: #{e.message}")
    end

    def sentinel_audited_changes(action)
      return {} if action == "destroyed"

      opts = self.class.sentinel_audit_options
      changes = saved_changes.except(*opts[:except])
      changes = changes.slice(*opts[:only]) if opts[:only]
      filter = ActiveSupport::ParameterFilter.new(Rails.application.config.filter_parameters)
      changes.to_h do |attr, (from, to)|
        masked = filter.filter(attr => from).values.first != from || filter.filter(attr => to).values.first != to
        [ attr, masked ? [ "[FILTERED]", "[FILTERED]" ] : [ from, to ] ]
      end
    end
  end
end
