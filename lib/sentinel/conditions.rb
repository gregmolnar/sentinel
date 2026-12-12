module Sentinel
  # Evaluates the condition tree stored on a rule against an event.
  #
  # A tree is either a group:
  #   { "match" => "all" | "any" | "none", "conditions" => [ ...nodes ] }
  # or a leaf:
  #   { "field" => "status", "operator" => "gte", "value" => "500" }
  #
  # Rules are data, never code: only the whitelisted operators below exist.
  module Conditions
    MATCH_MODES = %w[all any none].freeze

    OPERATORS = {
      "eq" => "equals",
      "not_eq" => "does not equal",
      "in" => "is one of",
      "not_in" => "is not one of",
      "contains" => "contains",
      "not_contains" => "does not contain",
      "starts_with" => "starts with",
      "ends_with" => "ends with",
      "matches" => "matches regex",
      "not_matches" => "does not match regex",
      "gt" => ">",
      "gte" => ">=",
      "lt" => "<",
      "lte" => "<=",
      "exists" => "is present",
      "not_exists" => "is blank",
      "cidr" => "is in network (CIDR)",
      "not_cidr" => "is not in network (CIDR)"
    }.freeze

    UNARY_OPERATORS = %w[exists not_exists].freeze
    REGEX_TIMEOUT = 0.05
    MAX_DEPTH = 6

    module_function

    def empty_tree
      { "match" => "all", "conditions" => [] }
    end

    def match?(tree, event)
      evaluate(normalize(tree), event)
    end

    # Same as match? but returns a tree of results, for the rule tester UI.
    def explain(tree, event)
      explain_node(normalize(tree), event)
    end

    def validate(tree, depth = 0)
      tree = normalize(tree)
      errors = []
      return [ "conditions are nested too deeply" ] if depth > MAX_DEPTH

      if group?(tree)
        errors << "unknown match mode #{tree["match"].inspect}" unless MATCH_MODES.include?(tree["match"].to_s)
        Array(tree["conditions"]).each { |child| errors.concat(validate(child, depth + 1)) }
      else
        errors << "condition is missing a field" if tree["field"].to_s.strip.empty?
        op = tree["operator"].to_s
        if !OPERATORS.key?(op)
          errors << "unknown operator #{op.inspect}"
        elsif !UNARY_OPERATORS.include?(op) && tree["value"].to_s.strip.empty? && !tree["value"].is_a?(Array)
          errors << "condition on #{tree["field"].inspect} is missing a value"
        elsif %w[matches not_matches].include?(op)
          begin
            Regexp.new(tree["value"].to_s)
          rescue RegexpError => e
            errors << "invalid regex for #{tree["field"].inspect}: #{e.message}"
          end
        elsif %w[cidr not_cidr].include?(op)
          list(tree["value"]).each do |net|
            IPAddr.new(net)
          rescue IPAddr::Error
            errors << "invalid network #{net.inspect}"
          end
        end
      end
      errors
    end

    def normalize(tree)
      case tree
      when nil, "" then empty_tree
      when String then normalize(JSON.parse(tree))
      when Array then { "match" => "all", "conditions" => tree }
      when Hash then tree.deep_stringify_keys
      else
        tree.respond_to?(:to_h) ? tree.to_h.deep_stringify_keys : empty_tree
      end
    end

    def group?(node)
      node.key?("conditions") || node.key?("match")
    end

    def evaluate(node, event)
      if group?(node)
        children = Array(node["conditions"]).map { |c| normalize(c) }
        return true if children.empty?

        case node["match"].to_s
        when "any" then children.any? { |c| evaluate(c, event) }
        when "none" then children.none? { |c| evaluate(c, event) }
        else children.all? { |c| evaluate(c, event) }
        end
      else
        compare(node["operator"].to_s, event.fetch(node["field"]), node["value"])
      end
    end

    def explain_node(node, event)
      if group?(node)
        children = Array(node["conditions"]).map { |c| explain_node(normalize(c), event) }
        results = children.map { |c| c[:result] }
        result =
          if results.empty? then true
          else
            case node["match"].to_s
            when "any" then results.any?
            when "none" then results.none?
            else results.all?
            end
          end
        { type: :group, match: node["match"].presence || "all", result: result, children: children }
      else
        actual = event.fetch(node["field"])
        { type: :condition, field: node["field"], operator: node["operator"], value: node["value"],
          actual: actual, result: compare(node["operator"].to_s, actual, node["value"]) }
      end
    end

    def compare(operator, actual, expected)
      case operator
      when "eq" then equal?(actual, expected)
      when "not_eq" then !equal?(actual, expected)
      when "in" then included?(actual, expected)
      when "not_in" then !included?(actual, expected)
      when "contains" then contains?(actual, expected)
      when "not_contains" then !contains?(actual, expected)
      when "starts_with" then !actual.nil? && actual.to_s.downcase.start_with?(expected.to_s.downcase)
      when "ends_with" then !actual.nil? && actual.to_s.downcase.end_with?(expected.to_s.downcase)
      when "matches" then regex_match?(actual, expected)
      when "not_matches" then !regex_match?(actual, expected)
      when "gt" then numeric_compare(actual, expected) { |a, b| a > b }
      when "gte" then numeric_compare(actual, expected) { |a, b| a >= b }
      when "lt" then numeric_compare(actual, expected) { |a, b| a < b }
      when "lte" then numeric_compare(actual, expected) { |a, b| a <= b }
      when "exists" then present?(actual)
      when "not_exists" then !present?(actual)
      when "cidr" then in_network?(actual, expected)
      when "not_cidr" then !actual.nil? && !in_network?(actual, expected)
      else false
      end
    end

    def present?(value)
      !(value.nil? || value == "" || (value.respond_to?(:empty?) && value.empty?))
    end

    def equal?(actual, expected)
      return false if actual.nil?
      return actual.map(&:to_s).include?(expected.to_s) if actual.is_a?(Array)

      actual.to_s == expected.to_s
    end

    def list(value)
      value.is_a?(Array) ? value.map(&:to_s) : value.to_s.split(",").map(&:strip).reject(&:empty?)
    end

    def included?(actual, expected)
      return false if actual.nil?
      values = list(expected)
      return actual.any? { |a| values.include?(a.to_s) } if actual.is_a?(Array)

      values.include?(actual.to_s)
    end

    def contains?(actual, expected)
      return false if actual.nil?
      needle = expected.to_s.downcase
      return actual.any? { |a| a.to_s.downcase == needle } if actual.is_a?(Array)
      return actual.keys.map(&:downcase).include?(needle) if actual.is_a?(Hash)

      actual.to_s.downcase.include?(needle)
    end

    def regex_match?(actual, expected)
      return false if actual.nil?
      regex_for(expected.to_s).match?(actual.to_s)
    rescue RegexpError, Regexp::TimeoutError
      false
    end

    def regex_for(source)
      @regex_cache ||= {}
      @regex_cache.shift if @regex_cache.size > 500
      @regex_cache[source] ||= Regexp.new(source, Regexp::IGNORECASE, timeout: REGEX_TIMEOUT)
    end

    def numeric_compare(actual, expected)
      a = Float(actual.to_s)
      b = Float(expected.to_s)
      yield a, b
    rescue ArgumentError, TypeError
      false
    end

    def in_network?(actual, expected)
      return false if actual.nil? || actual.to_s.empty?
      ip = IPAddr.new(actual.to_s)
      list(expected).any? do |net|
        IPAddr.new(net).include?(ip)
      rescue IPAddr::Error
        false
      end
    rescue IPAddr::Error
      false
    end
  end
end
