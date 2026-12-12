module Sentinel
  module IpIntel
    # Normalized IP intelligence and reputation record returned by every provider.
    class Result
      FIELDS = %w[
        ip version scope hostname country_code country region city
        asn org isp network abuse_score reports_count last_reported_at
        usage_type tags sources fetched_at error
      ].freeze

      attr_accessor(*FIELDS.map(&:to_sym))

      def self.from_h(hash)
        h = hash.to_h.transform_keys(&:to_s)
        attrs = h.slice(*FIELDS).transform_keys(&:to_sym)
        new(**attrs)
      end

      def initialize(ip:, **attrs)
        @ip = ip.to_s
        @tags = []
        @sources = []
        attrs.each do |key, value|
          key = key.to_s
          next unless FIELDS.include?(key)
          public_send("#{key}=", value)
        end
        @tags = Array(@tags).map { |t| t.to_s.downcase.strip }.reject(&:empty?).uniq
        @sources = Array(@sources).map(&:to_s).reject(&:empty?).uniq
        @abuse_score = @abuse_score.to_i.clamp(0, 100) unless @abuse_score.nil?
        @reports_count = @reports_count.to_i unless @reports_count.nil?
        @fetched_at ||= Time.current.utc.iso8601
      end

      def public?
        scope == "public"
      end

      def private?
        !public?
      end

      def location
        [ city, region, country.presence || country_code ].compact_blank.join(", ").presence
      end

      def risk_level
        return "internal" if private?

        if !abuse_score.nil?
          return "critical" if abuse_score >= 75
          return "high" if abuse_score >= 50
          return "medium" if abuse_score >= 20
          return "low" if abuse_score >= 1
          return "clean"
        end

        return "high" if (tags & %w[blocklisted malicious abuse botnet]).any?
        return "medium" if (tags & %w[tor proxy vpn]).any?
        return "clean" if tags.include?("allowlisted")

        "unknown"
      end

      def merge(other)
        return self if other.nil?

        other = self.class.from_h(other) unless other.is_a?(self.class)
        merged = {}
        (FIELDS - %w[tags sources abuse_score reports_count error]).each do |field|
          mine = public_send(field)
          theirs = other.public_send(field)
          merged[field.to_sym] = mine.present? ? mine : theirs
        end

        merged[:abuse_score] = [ abuse_score, other.abuse_score ].compact.max
        merged[:reports_count] = [ reports_count, other.reports_count ].compact.max
        merged[:tags] = (tags + other.tags).uniq
        merged[:sources] = (sources + other.sources).uniq
        merged[:error] = error.presence || other.error.presence
        self.class.new(ip: ip, **merged.except(:ip))
      end

      def to_h
        FIELDS.index_with { |f| public_send(f) }.compact
      end

      def as_json(*)
        to_h.merge("risk_level" => risk_level)
      end

      # Compact hash attached to event.metadata["ip_intel"] when event enrichment is enabled.
      def to_event_metadata
        {
          "scope" => scope,
          "risk_level" => risk_level,
          "country_code" => country_code,
          "country" => country,
          "region" => region,
          "city" => city,
          "asn" => asn,
          "org" => org,
          "isp" => isp,
          "network" => network,
          "hostname" => hostname,
          "abuse_score" => abuse_score,
          "reports_count" => reports_count,
          "usage_type" => usage_type,
          "tags" => tags.presence,
          "sources" => sources.presence
        }.compact
      end
    end
  end
end
