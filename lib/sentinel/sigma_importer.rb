require "strscan"
require "yaml"

module Sentinel
  # Converts Sigma YAML rules into Sentinel::Rule instances.
  #
  # Supports single- and multi-document YAML, standard Sigma modifiers
  # (contains, startswith, endswith, re, cidr, all, gt/gte/lt/lte, exists),
  # boolean condition expressions (and/or/not, parentheses, "1 of ...",
  # "all of them"), and count/timeframe aggregations.
  class SigmaImporter
    LEVEL_MAP = {
      "informational" => "info",
      "info" => "info",
      "low" => "low",
      "medium" => "medium",
      "high" => "high",
      "critical" => "critical"
    }.freeze

    LOGSOURCE_EVENT_MAP = {
      "webserver" => "http.request",
      "proxy" => "http.request",
      "application" => "http.request",
      "authentication" => "auth.login",
      "auth" => "auth.login"
    }.freeze

    FIELD_MAP = {
      # HTTP / webserver (IIS, Apache, Nginx, ECS)
      "cs-uri-stem" => "path",
      "cs-uri" => "path",
      "cs-uri-query" => "path",
      "c-uri" => "path",
      "url.path" => "path",
      "url.original" => "path",
      "uri" => "path",
      "request" => "path",
      "cs-method" => "http_method",
      "http.request.method" => "http_method",
      "method" => "http_method",
      "sc-status" => "status",
      "http.response.status_code" => "status",
      "status_code" => "status",
      "c-ip" => "ip",
      "src_ip" => "ip",
      "source.ip" => "ip",
      "client.ip" => "ip",
      "remote_addr" => "ip",
      "cs-user-agent" => "user_agent",
      "user_agent.original" => "user_agent",
      "user-agent" => "user_agent",
      "cs-username" => "actor_label",
      "user.name" => "actor_label",
      "username" => "actor_label",
      "user" => "actor_label",
      "cs-referer" => "metadata.referer",
      "http.request.referrer" => "metadata.referer",
      "referer" => "metadata.referer",
      "event.outcome" => "outcome",
      "event.action" => "name"
    }.freeze

    Entry = Struct.new(:rule, :warnings, keyword_init: true)

    def self.parse(yaml_text, enabled: false)
      new.parse(yaml_text, enabled: enabled)
    end

    def parse(yaml_text, enabled: false)
      raise Sentinel::Error, "Sigma YAML is empty." if yaml_text.to_s.strip.empty?

      docs = safe_load_stream(yaml_text.to_s).compact
      raise Sentinel::Error, "No Sigma rules found in YAML." if docs.empty?

      docs.map { |doc| convert_document(doc, enabled: enabled) }
    rescue Psych::Exception => e
      raise Sentinel::Error, "Invalid YAML: #{e.message}"
    end

    private

    def safe_load_stream(yaml)
      if YAML.respond_to?(:safe_load_stream)
        return YAML.safe_load_stream(yaml, permitted_classes: [ Date, Time ], aliases: true)
      end

      safe_load_stream_fallback(yaml)
    end

    def safe_load_stream_fallback(yaml)
      class_loader = Psych::ClassLoader::Restricted.new([ Date, Time ].map(&:to_s), [])
      scanner = Psych::ScalarScanner.new(class_loader)
      docs = []
      Psych.parse_stream(yaml) do |node|
        visitor = Psych::Visitors::ToRuby.new(scanner, class_loader)
        docs << visitor.accept(node)
      end
      docs
    end

    def convert_document(doc, enabled:)
      raise Sentinel::Error, "Each Sigma document must be a YAML mapping." unless doc.is_a?(Hash)

      doc = doc.deep_stringify_keys
      warnings = []

      detection = doc["detection"]
      raise Sentinel::Error, "Sigma rule #{doc["title"].inspect} is missing a 'detection' section." unless detection.is_a?(Hash)

      condition_expr = detection["condition"]
      raise Sentinel::Error, "Sigma rule #{doc["title"].inspect} is missing 'detection.condition'." if condition_expr.to_s.strip.empty?

      condition_str = condition_expr.is_a?(Array) ? condition_expr.join(" or ") : condition_expr.to_s
      main_expr, agg_expr = split_aggregation(condition_str)

      selections = {}
      detection.each do |key, value|
        next if %w[condition timeframe].include?(key)

        selections[key] = convert_selection(value, warnings)
      end

      tree = simplify(parse_condition(main_expr, selections, warnings))
      tree = { "match" => "all", "conditions" => [ tree ] } unless Sentinel::Conditions.group?(tree)

      agg = parse_aggregation(agg_expr, detection["timeframe"], warnings)

      rule = Sentinel::Rule.new(
        name: doc["title"].presence || "Imported Sigma rule",
        description: build_description(doc),
        severity: LEVEL_MAP.fetch(doc["level"].to_s.downcase, "medium"),
        event_name: map_logsource(doc["logsource"]),
        conditions: tree,
        threshold: agg[:threshold] || 1,
        window_seconds: agg[:window_seconds] || 300,
        group_by: agg[:group_by].to_s,
        suppress_seconds: 3600,
        enabled: enabled,
        notify: true
      )

      Entry.new(rule: rule, warnings: warnings.uniq)
    end

    def build_description(doc)
      parts = []
      parts << doc["description"].to_s.strip if doc["description"].present?
      meta = []
      meta << "Sigma ID: #{doc["id"]}" if doc["id"].present?
      meta << "Author: #{doc["author"]}" if doc["author"].present?
      meta << "Tags: #{Array(doc["tags"]).join(", ")}" if doc["tags"].present?
      parts << meta.join(" · ") if meta.any?
      parts.join("\n\n").presence
    end

    def map_logsource(logsource)
      return "" unless logsource.is_a?(Hash)

      %w[category service product].each do |key|
        mapped = LOGSOURCE_EVENT_MAP[logsource[key].to_s.downcase]
        return mapped if mapped
      end
      ""
    end

    def map_field(raw_field)
      field = raw_field.to_s.strip
      return FIELD_MAP[field.downcase] if FIELD_MAP.key?(field.downcase)
      return field if Sentinel::Event::STANDARD_FIELDS.include?(field)
      return field if field.start_with?("metadata.")

      "metadata.#{field}"
    end

    def convert_selection(value, warnings)
      case value
      when Hash
        children = value.map { |k, v| convert_field_matcher(k, v, warnings) }.compact
        { "match" => "all", "conditions" => children }
      when Array
        if value.all? { |item| item.is_a?(Hash) }
          { "match" => "any", "conditions" => value.map { |item| convert_selection(item, warnings) } }
        else
          warnings << "Keyword list selection mapped to path contains; review the target field."
          { "match" => "any", "conditions" => value.map { |kw| leaf("path", "contains", kw.to_s) } }
        end
      else
        warnings << "Unsupported selection value #{value.inspect}; skipped."
        Sentinel::Conditions.empty_tree
      end
    end

    def convert_field_matcher(raw_key, raw_value, warnings)
      field_name, *modifiers = raw_key.to_s.split("|")
      field = map_field(field_name)
      mods = modifiers.map(&:downcase)

      require_all = mods.delete("all").present?
      mods.delete("cased") # Sentinel string operators are case-insensitive; noted below if needed

      if raw_value.nil?
        return leaf(field, "not_exists")
      end

      if mods.include?("exists")
        return leaf(field, raw_value ? "exists" : "not_exists")
      end

      if (unknown = mods - %w[contains startswith endswith re cidr gt gte lt lte]).any?
        warnings << "Unsupported Sigma modifier(s) #{unknown.map { |m| "|#{m}" }.join} on #{field_name.inspect}; approximated."
      end

      values = raw_value.is_a?(Array) ? raw_value : [ raw_value ]

      if mods.include?("cidr")
        return leaf(field, "cidr", values.map(&:to_s).join(", "))
      end

      if mods.empty? && !require_all && values.size > 1 && values.none? { |v| wildcard?(v.to_s) }
        return leaf(field, "in", values.map(&:to_s).join(", "))
      end

      nodes = values.map { |val| build_leaf(field, mods, val) }
      return nodes.first if nodes.size == 1

      { "match" => (require_all ? "all" : "any"), "conditions" => nodes }
    end

    def build_leaf(field, mods, val)
      str = val.to_s
      if mods.include?("re")
        leaf(field, "matches", str)
      elsif mods.include?("contains")
        leaf(field, "contains", str)
      elsif mods.include?("startswith")
        leaf(field, "starts_with", str)
      elsif mods.include?("endswith")
        leaf(field, "ends_with", str)
      elsif (num_op = (%w[gt gte lt lte] & mods).first)
        leaf(field, num_op, str)
      else
        wildcard_leaf(field, str)
      end
    end

    def wildcard_leaf(field, str)
      return leaf(field, "eq", str) unless wildcard?(str)

      # Simple *foo*, foo*, *foo patterns map to readable string operators.
      inner = str.delete_prefix("*").delete_suffix("*")
      if !wildcard?(inner)
        return leaf(field, "contains", inner) if str.start_with?("*") && str.end_with?("*")
        return leaf(field, "ends_with", inner) if str.start_with?("*")
        return leaf(field, "starts_with", inner) if str.end_with?("*")
      end

      # General glob -> anchored regex
      regex = "\\A" + str.gsub(/(\*|\?|[^*?]+)/) do |part|
        case part
        when "*" then ".*"
        when "?" then "."
        else Regexp.escape(part)
        end
      end + "\\z"
      leaf(field, "matches", regex)
    end

    def wildcard?(str)
      str.include?("*") || str.include?("?")
    end

    def leaf(field, operator, value = nil)
      node = { "field" => field, "operator" => operator }
      node["value"] = value unless value.nil?
      node
    end

    # Condition expression parser --------------------------------------------

    def split_aggregation(expr)
      parts = expr.split("|", 2)
      [ parts[0].strip, parts[1]&.strip ]
    end

    def parse_aggregation(agg_expr, timeframe, warnings)
      result = {}
      if timeframe.present?
        begin
          result[:window_seconds] = Sentinel::Duration.parse(timeframe)
        rescue ArgumentError
          warnings << "Could not parse timeframe #{timeframe.inspect}; defaulted to 5m."
        end
      end
      return result if agg_expr.blank?

      # Matches e.g. "count() by c-ip > 10" or "count(user) by src_ip >= 5" or "count() > 20"
      if (m = agg_expr.match(/\Acount\([^)]*\)\s*(?:by\s+([^\s><=]+)\s*)?(>=|>)\s*(\d+)\z/i))
        group_raw, op, num = m[1], m[2], m[3].to_i
        result[:group_by] = map_field(group_raw) if group_raw.present?
        result[:threshold] = op == ">" ? num + 1 : num
      else
        warnings << "Unsupported Sigma aggregation #{agg_expr.inspect}; set threshold/group manually."
      end
      result
    end

    def parse_condition(expr, selections, warnings)
      tokens = tokenize(expr)
      parser = ConditionParser.new(tokens, selections, warnings)
      node = parser.parse
      if parser.remaining?
        warnings << "Trailing tokens in Sigma condition #{expr.inspect} were ignored."
      end
      node
    end

    def tokenize(expr)
      tokens = []
      scanner = StringScanner.new(expr)
      until scanner.eos?
        if scanner.skip(/\s+/)
          next
        elsif (tok = scanner.scan(/[()]/))
          tokens << tok
        elsif (tok = scanner.scan(/(?:1|all)\s+of\s+[A-Za-z0-9_*]+/i))
          tokens << tok
        elsif (tok = scanner.scan(/[A-Za-z0-9_*.-]+/))
          tokens << tok
        else
          scanner.getch
        end
      end
      tokens
    end

    class ConditionParser
      def initialize(tokens, selections, warnings)
        @tokens = tokens
        @pos = 0
        @selections = selections
        @warnings = warnings
      end

      def parse
        parse_or
      end

      def remaining?
        @pos < @tokens.size
      end

      private

      def peek
        @tokens[@pos]
      end

      def consume
        tok = @tokens[@pos]
        @pos += 1
        tok
      end

      def parse_or
        items = [ parse_and ]
        while peek&.casecmp?("or")
          consume
          items << parse_and
        end
        items.size == 1 ? items.first : { "match" => "any", "conditions" => items }
      end

      def parse_and
        items = [ parse_not ]
        while peek&.casecmp?("and")
          consume
          items << parse_not
        end
        items.size == 1 ? items.first : { "match" => "all", "conditions" => items }
      end

      def parse_not
        if peek&.casecmp?("not")
          consume
          { "match" => "none", "conditions" => [ parse_not ] }
        else
          parse_primary
        end
      end

      def parse_primary
        tok = consume
        return Sentinel::Conditions.empty_tree if tok.nil?

        if tok == "("
          node = parse_or
          consume if peek == ")"
          node
        elsif (m = tok.match(/\A(1|all)\s+of\s+(.+)\z/i))
          quantifier = m[1].downcase
          target = m[2]
          matched =
            if target.casecmp?("them")
              @selections.values
            else
              @selections.select { |k, _| File.fnmatch?(target, k) }.values
            end
          if matched.empty?
            @warnings << "Condition referenced #{tok.inspect}, which matched no selections."
            Sentinel::Conditions.empty_tree
          else
            { "match" => (quantifier == "all" ? "all" : "any"), "conditions" => matched }
          end
        elsif @selections.key?(tok)
          @selections[tok]
        else
          @warnings << "Unknown selection #{tok.inspect} in Sigma condition."
          Sentinel::Conditions.empty_tree
        end
      end
    end

    # Collapses redundant nested groups so the UI condition builder stays clean.
    def simplify(node)
      return node unless Sentinel::Conditions.group?(node)

      mode = node["match"].to_s.presence || "all"
      children = Array(node["conditions"]).map { |c| simplify(c) }.reject do |c|
        Sentinel::Conditions.group?(c) && Array(c["conditions"]).empty?
      end

      # Flatten same-mode children (all inside all, any inside any)
      if %w[all any].include?(mode)
        children = children.flat_map do |c|
          if Sentinel::Conditions.group?(c) && c["match"] == mode
            Array(c["conditions"])
          else
            [ c ]
          end
        end
      end

      return children.first if children.size == 1 && %w[all any].include?(mode)

      { "match" => mode, "conditions" => children }
    end
  end
end
