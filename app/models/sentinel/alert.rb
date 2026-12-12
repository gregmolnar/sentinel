module Sentinel
  class Alert < ApplicationRecord
    STATUSES = %w[open acknowledged resolved false_positive].freeze
    ACTIVE_STATUSES = %w[open acknowledged].freeze
    SEVERITY_RANK = Sentinel::Rule::SEVERITIES.each_with_index.to_h.freeze

    belongs_to :rule, class_name: "Sentinel::Rule", optional: true
    has_many :notes, -> { order(:created_at) }, class_name: "Sentinel::AlertNote", dependent: :delete_all

    validates :status, inclusion: { in: STATUSES }
    validates :severity, inclusion: { in: Sentinel::Rule::SEVERITIES }

    scope :active, -> { where(status: ACTIVE_STATUSES) }
    scope :live, -> { where(dry_run: false) }
    scope :recent_first, -> { order(last_seen_at: :desc) }

    def self.severity_at_least?(severity, minimum)
      return true if minimum.blank?

      SEVERITY_RANK.fetch(severity.to_s, 0) >= SEVERITY_RANK.fetch(minimum.to_s, 0)
    end

    def self.by_severity
      live.active.group(:severity).count
    end

    # Merges any duplicate active (open/acknowledged) alerts that share the same
    # rule, fingerprint, and dry_run flag, keeping the earliest one.
    def self.deduplicate_active!
      merged_count = 0
      groups = active.group(:rule_id, :fingerprint, :dry_run).having("COUNT(*) > 1").pluck(:rule_id, :fingerprint, :dry_run)

      groups.each do |rule_id, fingerprint, dry_run|
        alerts = active.where(rule_id: rule_id, fingerprint: fingerprint, dry_run: dry_run).order(:id).to_a
        keeper = alerts.shift
        next if alerts.empty?

        transaction do
          merged_events = Array(keeper.sample_events)
          total_count = keeper.event_count
          first_seen = keeper.first_seen_at
          last_seen = keeper.last_seen_at
          notified_at = keeper.notified_at
          assignee = keeper.assignee
          status = keeper.status

          alerts.each do |dup|
            total_count += dup.event_count
            first_seen = [ first_seen, dup.first_seen_at ].compact.min
            last_seen = [ last_seen, dup.last_seen_at ].compact.max
            notified_at = [ notified_at, dup.notified_at ].compact.max
            assignee ||= dup.assignee
            status = "acknowledged" if dup.status == "acknowledged"
            merged_events.concat(Array(dup.sample_events))
            Sentinel::AlertNote.where(alert_id: dup.id).update_all(alert_id: keeper.id)
            dup.delete
            merged_count += 1
          end

          keeper.update_columns(
            event_count: total_count,
            first_seen_at: first_seen,
            last_seen_at: last_seen,
            notified_at: notified_at,
            assignee: assignee,
            status: status,
            sample_events: merged_events.last(Sentinel::AlertRecorder::SAMPLE_LIMIT)
          )
        end
      end

      merged_count
    end

    def active?
      ACTIVE_STATUSES.include?(status)
    end

    def transition_to!(new_status, by: nil, note: nil)
      new_status = new_status.to_s
      raise ArgumentError, "unknown status #{new_status.inspect}" unless STATUSES.include?(new_status)
      return self if new_status == status

      if ACTIVE_STATUSES.include?(new_status) && !active? &&
         self.class.active.where(rule_id: rule_id, fingerprint: fingerprint, dry_run: dry_run).where.not(id: id).exists?
        raise ArgumentError, "An active alert already exists for this rule and group."
      end

      transaction do
        attrs = { status: new_status }
        if %w[resolved false_positive].include?(new_status)
          attrs.merge!(resolved_at: Time.current, resolved_by: by)
        else
          attrs.merge!(resolved_at: nil, resolved_by: nil)
        end
        update!(attrs)
        notes.create!(kind: "status", author: by, body: [ "Status changed to #{new_status.humanize.downcase}", note.presence ].compact.join(": "))
      end
      self
    end

    def assign!(assignee, by: nil)
      update!(assignee: assignee.presence)
      notes.create!(kind: "status", author: by, body: assignee.present? ? "Assigned to #{assignee}" : "Unassigned")
    end

    def events
      Array(sample_events).map { |h| Sentinel::Event.from_h(h) }
    end

    # Events from the event store that share this alert's group, around its lifetime.
    def related_events(limit: 50)
      store = Sentinel.event_store
      return [] unless store.searchable?

      window = rule&.window_seconds.to_i
      field = rule&.group_fields&.first
      filters = { since: first_seen_at - window, until_time: last_seen_at + 1, limit: limit }
      filters[:name] = rule.event_name if rule&.event_name.present? && !rule.event_name.include?(",")
      if field && group_value.present? && rule.group_fields.size == 1
        filters[:field] = field
        filters[:value] = group_value
      end
      store.search(**filters)
    end

    def as_payload
      {
        "id" => id,
        "title" => title,
        "severity" => severity,
        "status" => status,
        "rule" => rule_name,
        "group_value" => group_value,
        "event_count" => event_count,
        "first_seen_at" => first_seen_at&.utc&.iso8601,
        "last_seen_at" => last_seen_at&.utc&.iso8601,
        "sample_event" => Array(sample_events).last
      }
    end
  end
end
