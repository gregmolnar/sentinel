module Sentinel
  # The normalized event every collector produces and every rule evaluates.
  # It is storage agnostic: event stores persist it, rules only read it.
  class Event
    STANDARD_FIELDS = %w[
      name occurred_at ip actor_type actor_id actor_label outcome
      request_id http_method path status user_agent
    ].freeze

    attr_accessor :id, :metadata, *STANDARD_FIELDS.map(&:to_sym)

    def self.from_h(hash)
      h = hash.to_h.transform_keys(&:to_s)
      attrs = h.slice(*(STANDARD_FIELDS - %w[name occurred_at])).transform_keys(&:to_sym)
      event = new(name: h.fetch("name"), occurred_at: h["occurred_at"], metadata: h["metadata"] || {}, **attrs)
      event.id = h["id"]
      event
    end

    def initialize(name:, occurred_at: nil, metadata: {}, actor: :__unset, **attributes)
      @name = name.to_s
      @occurred_at = coerce_time(occurred_at)
      @metadata = normalize_metadata(metadata)
      self.actor = actor unless actor == :__unset

      attributes.each do |key, value|
        key = key.to_s
        raise ArgumentError, "unknown event attribute: #{key}" unless STANDARD_FIELDS.include?(key)
        public_send("#{key}=", value)
      end
      @status = @status.to_i if @status.is_a?(String) && @status.match?(/\A\d+\z/)
    end

    def actor=(actor)
      @actor_type, @actor_id, @actor_label = Actor.describe(actor)
    end

    def actor?
      actor_id.present? || actor_label.present?
    end

    # Reads a field by name. Standard fields are top level ("ip", "status"),
    # metadata is reachable with dots ("metadata.controller" or just "controller").
    def fetch(field)
      key, *rest = field.to_s.split(".")
      return nil if key.nil?

      if key == "metadata"
        dig_metadata(rest)
      elsif STANDARD_FIELDS.include?(key) && rest.empty?
        value = public_send(key)
        value.respond_to?(:iso8601) ? value.iso8601 : value
      else
        dig_metadata([ key, *rest ])
      end
    end
    alias_method :[], :fetch

    def to_h
      h = STANDARD_FIELDS.index_with { |f| public_send(f) }
      h["occurred_at"] = occurred_at.utc.iso8601(6)
      h["metadata"] = metadata
      h["id"] = id if id
      h.compact
    end

    def as_json(*)
      to_h
    end

    # Flattened list of field paths present on this event, used for autocompletion.
    def field_paths
      paths = STANDARD_FIELDS.select { |f| !public_send(f).nil? }
      walk = lambda do |hash, prefix|
        hash.each do |k, v|
          path = "#{prefix}#{k}"
          paths << path
          walk.call(v, "#{path}.") if v.is_a?(Hash) && prefix.count(".") < 3
        end
      end
      walk.call(metadata, "metadata.")
      paths
    end

    private

    def dig_metadata(keys)
      return metadata if keys.empty?

      keys.reduce(metadata) do |value, key|
        case value
        when Hash then value[key]
        when Array then key.match?(/\A\d+\z/) ? value[key.to_i] : nil
        end
      end
    end

    def coerce_time(value)
      case value
      when nil then Time.current
      when String then Time.iso8601(value).in_time_zone
      when Time, ActiveSupport::TimeWithZone, DateTime then value.in_time_zone
      when Numeric then Time.at(value).in_time_zone
      else raise ArgumentError, "invalid occurred_at: #{value.inspect}"
      end
    rescue ArgumentError
      Time.zone.parse(value.to_s) || raise
    end

    def normalize_metadata(metadata)
      JSON.parse(JSON.generate((metadata || {}).as_json))
    end
  end
end
