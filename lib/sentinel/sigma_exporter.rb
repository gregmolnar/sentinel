require "digest"
require "yaml"

module Sentinel
  # Converts Sentinel::Rule instances into Sigma YAML format.
  # The output is compatible with Sentinel::SigmaImporter for round-trip import/export.
  class SigmaExporter
    LEVEL_MAP = {
      "info" => "informational",
      "low" => "low",
      "medium" => "medium",
      "high" => "high",
      "critical" => "critical"
    }.freeze

    REVERSE_FIELD_MAP = {
      "path" => "cs-uri-stem",
      "http_method" => "cs-method",
      "status" => "sc-status",
      "ip" => "c-ip",
      "user_agent" => "cs-user-agent",
      "actor_label" => "cs-username",
      "metadata.referer" => "cs-referer",
      "outcome" => "event.outcome",
      "name" => "event.action"
    }.freeze

    NEGATED_OPERATORS = {
      "not_eq" => "eq",
      "not_in" => "in",
      "not_contains" => "contains",
      "not_matches" => "matches",
      "not_cidr" => "cidr"
    }.freeze

    def self.export(rule)
      new.export(rule)
    end

    def self.export_all(rules)
      Array(rules).map { |rule| export(rule) }.join("\n")
    end

    def self.filename(rule)
      slug = rule.name.to_s.parameterize.presence || "sentinel-rule-#{rule.id || "export"}"
      "#{slug}.yml"
    end

    def export(rule)
      @counter = 0
      @selections = {}

      doc = {
        "title" => rule.name.to_s,
        "id" => stable_uuid(rule),
        "status" => rule_status(rule)
      }
      doc["description"] = rule.description.to_s if rule.description.present?
      doc["level"] = LEVEL_MAP.fetch(rule.severity.to_s, "medium")
      doc["logsource"] = build_logsource(rule.event_name)
      doc["detection"] = build_detection(rule)

      YAML.dump(doc)
    end

    private

    def stable_uuid(rule)
      hex = Digest::SHA256.hexdigest("sentinel-rule:#{rule.id || rule.name}")[0, 32]
      "#{hex[0, 8]}-#{hex[8, 4]}-4#{hex[13, 3]}-a#{hex[17, 3]}-#{hex[20, 12]}"
    end

    def rule_status(rule)
      return "experimental" if rule.dry_run
      rule.enabled ? "stable" : "test"
    end

    def build_logsource(event_name)
      first = event_name.to_s.split(",").first.to_s.strip
      case first
      when "http.request", "http.*"
        { "category" => "webserver" }
      when "auth.login", "auth.logout", "auth.*"
        { "category" => "authentication" }
      when ""
        { "category" => "application" }
      else
        { "category" => "application", "service" => first }
      end
    end

    def build_detection(rule)
      tree = Sentinel::Conditions.normalize(rule.conditions)
      children = Array(tree["conditions"])

      expr = if children.empty?
               fallback_field = rule.group_fields.first || "name"
               key = "#{map_field(fallback_field)}|exists"
               name = register_selection({ key => true })
               name
             else
               compile_node(tree)
             end

      detection = @selections.dup

      needs_agg = rule.threshold.to_i > 1 || rule.group_by.present?
      if needs_agg
        detection["timeframe"] = rule.window
        group_field = rule.group_fields.first
        agg = if group_field.present?
                "count() by #{map_field(group_field)} >= #{rule.threshold}"
              else
                "count() >= #{rule.threshold}"
              end
        expr = "#{expr} | #{agg}"
      end

      detection["condition"] = expr
      detection
    end

    def compile_node(node)
      node = Sentinel::Conditions.normalize(node)
      if Sentinel::Conditions.group?(node)
        compile_group(node)
      else
        compile_leaf(node)
      end
    end

    def compile_group(group)
      mode = group["match"].to_s.presence || "all"
      children = Array(group["conditions"])
      return register_selection({ "event.action|exists" => true }) if children.empty?

      if mode == "all" && mergeable_all_leaves?(children)
        merged = {}
        children.each do |leaf|
          k, v = leaf_to_matcher(leaf)
          merged[k] = v
        end
        return register_selection(merged)
      end

      compiled = children.map { |child| compile_node(child) }

      case mode
      when "all"
        join_expr(compiled, " and ")
      when "any"
        join_expr(compiled, " or ")
      when "none"
        inner = compiled.size == 1 ? compiled.first : "(#{compiled.join(" or ")})"
        "not #{wrap_if_compound(inner)}"
      else
        join_expr(compiled, " and ")
      end
    end

    def compile_leaf(leaf)
      op = leaf["operator"].to_s
      if NEGATED_OPERATORS.key?(op)
        positive = leaf.merge("operator" => NEGATED_OPERATORS[op])
        k, v = leaf_to_matcher(positive)
        sel = register_selection({ k => v }, prefix: "filter")
        "not #{sel}"
      else
        k, v = leaf_to_matcher(leaf)
        register_selection({ k => v })
      end
    end

    def mergeable_all_leaves?(children)
      return false if children.empty?

      keys = []
      children.all? do |child|
        next false if Sentinel::Conditions.group?(child)
        next false if NEGATED_OPERATORS.key?(child["operator"].to_s)

        k, = leaf_to_matcher(child)
        next false if keys.include?(k)

        keys << k
        true
      end
    end

    def leaf_to_matcher(leaf)
      field = map_field(leaf["field"])
      op = leaf["operator"].to_s
      val = leaf["value"]

      case op
      when "eq"
        [ field, coerce_scalar(val) ]
      when "in"
        list = split_list(val).map { |v| coerce_scalar(v) }
        [ field, list.size == 1 ? list.first : list ]
      when "contains"
        [ "#{field}|contains", val.to_s ]
      when "starts_with"
        [ "#{field}|startswith", val.to_s ]
      when "ends_with"
        [ "#{field}|endswith", val.to_s ]
      when "matches"
        [ "#{field}|re", val.to_s ]
      when "gt", "gte", "lt", "lte"
        [ "#{field}|#{op}", coerce_number(val) ]
      when "exists"
        [ "#{field}|exists", true ]
      when "not_exists"
        [ "#{field}|exists", false ]
      when "cidr"
        list = split_list(val)
        [ "#{field}|cidr", list.size == 1 ? list.first : list ]
      else
        [ field, coerce_scalar(val) ]
      end
    end

    def map_field(field)
      f = field.to_s.strip
      return REVERSE_FIELD_MAP[f] if REVERSE_FIELD_MAP.key?(f)

      if f.start_with?("metadata.")
        stripped = f.delete_prefix("metadata.")
        unless Sentinel::Event::STANDARD_FIELDS.include?(stripped) || Sentinel::SigmaImporter::FIELD_MAP.key?(stripped.downcase)
          return stripped
        end
      end

      f
    end

    def register_selection(mapping, prefix: "selection")
      name = if prefix == "selection" && !@selections.key?("selection")
               "selection"
             else
               @counter += 1
               "#{prefix}_#{@counter}"
             end
      @selections[name] = mapping
      name
    end

    def join_expr(parts, operator)
      return parts.first if parts.size == 1

      parts.map { |p| wrap_if_compound(p) }.join(operator)
    end

    def wrap_if_compound(expr)
      return expr unless expr.include?(" and ") || expr.include?(" or ")
      return expr if expr.start_with?("(") && expr.end_with?(")")

      "(#{expr})"
    end

    def split_list(val)
      val.is_a?(Array) ? val.map(&:to_s) : val.to_s.split(",").map(&:strip).reject(&:empty?)
    end

    def coerce_scalar(val)
      return val if val.is_a?(Integer) || val.is_a?(Float) || val == true || val == false

      str = val.to_s
      return str.to_i if str.match?(/\A-?\d+\z/)

      str
    end

    def coerce_number(val)
      return val if val.is_a?(Numeric)

      str = val.to_s.strip
      return str.to_i if str.match?(/\A-?\d+\z/)
      return str.to_f if str.match?(/\A-?\d+\.\d+\z/)

      str
    end
  end
end
