module Sentinel
  # Parses and formats the short durations used in rules ("30s", "5m", "2h", "1d").
  module Duration
    UNITS = { "s" => 1, "m" => 60, "h" => 3600, "d" => 86_400, "w" => 604_800 }.freeze

    module_function

    def parse(value)
      return nil if value.nil? || value.to_s.strip.empty?
      return value.to_i if value.is_a?(Numeric)

      str = value.to_s.strip.downcase
      return str.to_i if str.match?(/\A\d+\z/)

      total = 0
      matched = false
      str.scan(/(\d+)\s*([smhdw])/) do |amount, unit|
        matched = true
        total += amount.to_i * UNITS.fetch(unit)
      end
      raise ArgumentError, "invalid duration: #{value.inspect}" unless matched && str.gsub(/\d+\s*[smhdw]/, "").strip.empty?

      total
    end

    def format(seconds)
      return "" if seconds.nil?
      seconds = seconds.to_i
      return "0s" if seconds.zero?

      UNITS.to_a.reverse.each do |unit, size|
        return "#{seconds / size}#{unit}" if (seconds % size).zero?
      end
      "#{seconds}s"
    end
  end
end
