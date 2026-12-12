module Sentinel
  class Rule < ApplicationRecord
    SEVERITIES = %w[info low medium high critical].freeze
    # Changing any of these starts a new version and resets the rule's counters.
    LOGIC_ATTRIBUTES = %w[event_name conditions threshold window_seconds group_by].freeze
    TRACKED_ATTRIBUTES = %w[name description enabled dry_run notify severity event_name conditions
                            threshold window_seconds group_by suppress_seconds].freeze

    has_many :alerts, class_name: "Sentinel::Alert", dependent: :nullify
    has_many :versions, -> { order(version: :desc) }, class_name: "Sentinel::RuleVersion", dependent: :delete_all

    attribute :conditions, :json, default: -> { Sentinel::Conditions.empty_tree }

    validates :name, presence: true, length: { maximum: 200 }
    validates :severity, inclusion: { in: SEVERITIES }
    validates :threshold, numericality: { only_integer: true, greater_than_or_equal_to: 1 }
    validates :window_seconds, numericality: { only_integer: true, greater_than_or_equal_to: 1, less_than_or_equal_to: 30.days.to_i }
    validates :suppress_seconds, numericality: { only_integer: true, greater_than_or_equal_to: 0 }
    validate :validate_conditions
    validate :validate_durations

    scope :enabled, -> { where(enabled: true) }

    before_save :bump_version
    after_save :record_version

    def self.signature
      [ count, maximum(:updated_at)&.to_f ]
    end

    def self.from_template(key)
      template = Sentinel::RuleTemplates.find(key)
      return new unless template

      new(template.except(:key).merge(template_key: template[:key]))
    end

    def build_clone
      copy_name = "#{name} (copy)"
      copy_name = "#{name[0, 193]} (copy)" if copy_name.length > 200

      self.class.new(
        name: copy_name,
        description: description,
        enabled: false,
        dry_run: dry_run,
        notify: notify,
        severity: severity,
        event_name: event_name,
        conditions: conditions.deep_dup,
        threshold: threshold,
        window_seconds: window_seconds,
        group_by: group_by,
        suppress_seconds: suppress_seconds
      )
    end

    def matches?(event)
      matches_event_name?(event.name) && Sentinel::Conditions.match?(conditions, event)
    end

    def matches_event_name?(name)
      patterns = event_name.to_s.split(",").map(&:strip).reject(&:empty?)
      return true if patterns.empty?

      patterns.any? { |pattern| File.fnmatch?(pattern, name.to_s, File::FNM_EXTGLOB) }
    end

    def group_value(event)
      fields = group_fields
      return "*" if fields.empty?

      fields.map { |f| event.fetch(f).to_s }.join(" | ")
    end

    def group_fields
      group_by.to_s.split(",").map(&:strip).reject(&:empty?)
    end

    # Form helpers ----------------------------------------------------------

    def conditions_json
      @conditions_json || JSON.pretty_generate(conditions || Sentinel::Conditions.empty_tree)
    end

    def conditions_json=(value)
      @conditions_json = value
      self.conditions = value.blank? ? Sentinel::Conditions.empty_tree : JSON.parse(value)
    rescue JSON::ParserError => e
      @conditions_json_error = e.message
    end

    def window
      Sentinel::Duration.format(window_seconds)
    end

    def window=(value)
      self.window_seconds = Sentinel::Duration.parse(value)
    rescue ArgumentError
      @duration_errors = (@duration_errors || []) << [ :window, value ]
    end

    def suppress
      Sentinel::Duration.format(suppress_seconds)
    end

    def suppress=(value)
      self.suppress_seconds = value.to_s.strip.empty? ? 0 : Sentinel::Duration.parse(value)
    rescue ArgumentError
      @duration_errors = (@duration_errors || []) << [ :suppress, value ]
    end

    def summary
      parts = []
      parts << (threshold == 1 ? "every match" : "#{threshold}+ matches in #{window}")
      parts << "per #{group_by}" if group_by.present?
      parts.join(" ")
    end

    private

    def validate_conditions
      if @conditions_json_error
        errors.add(:conditions, "is not valid JSON (#{@conditions_json_error})")
        return
      end
      Sentinel::Conditions.validate(conditions).each { |message| errors.add(:conditions, message) }
    rescue JSON::ParserError, TypeError => e
      errors.add(:conditions, "are invalid (#{e.message})")
    end

    def validate_durations
      Array(@duration_errors).each do |attribute, value|
        errors.add(attribute, "#{value.inspect} is not a duration (use e.g. 30s, 5m, 2h, 1d)")
      end
    end

    def bump_version
      self.version = (version || 0) + 1 if persisted? && (changed & LOGIC_ATTRIBUTES).any?
    end

    def record_version
      changes = saved_changes.slice(*TRACKED_ATTRIBUTES)
      return if changes.empty?

      versions.create!(
        version: version,
        snapshot: attributes.slice(*TRACKED_ATTRIBUTES),
        changeset: changes,
        author: Sentinel::Current.user_label
      )
    end
  end
end
