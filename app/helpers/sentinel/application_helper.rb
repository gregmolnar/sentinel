module Sentinel
  module ApplicationHelper
    ASSET_ROOT = Sentinel::Engine.root.join("app/assets")

    def sentinel_inline_css
      css = Rails.env.development? ? ASSET_ROOT.join("stylesheets/sentinel/application.css").read : (@@sentinel_css ||= ASSET_ROOT.join("stylesheets/sentinel/application.css").read)
      tag.style(css.html_safe, nonce: content_security_policy_nonce)
    end

    def sentinel_inline_js
      js = Rails.env.development? ? ASSET_ROOT.join("javascripts/sentinel/application.js").read : (@@sentinel_js ||= ASSET_ROOT.join("javascripts/sentinel/application.js").read)
      tag.script(js.html_safe, nonce: content_security_policy_nonce)
    end

    def severity_badge(severity)
      tag.span(severity.to_s, class: "badge sev-#{severity}")
    end

    def status_badge(status)
      tag.span(status.to_s.humanize, class: "badge status-#{status}")
    end

    def outcome_badge(outcome)
      return "" if outcome.blank?
      tag.span(outcome, class: "badge outcome-#{outcome}")
    end

    def risk_badge(level)
      return "" if level.blank?
      tag.span(level.to_s, class: "badge risk-#{level}")
    end

    def ip_tag_badges(tags)
      safe_join(Array(tags).map { |t| tag.span(t, class: "badge ip-tag") }, " ")
    end

    def parry_available?
      Sentinel::ParryIntegration.available?
    end

    def parry_blocked?(ip)
      return false if ip.blank? || !parry_available?

      @parry_rule_set = Sentinel::ParryIntegration.rule_set unless defined?(@parry_rule_set)
      Sentinel::ParryIntegration.blocked?(ip, rule_set: @parry_rule_set)
    end

    def blocked_host_badge(ip, label: "Blocked")
      return "" unless parry_blocked?(ip)

      tag.span(label, class: "badge blocked", title: "Blocked in Parry")
    end

    def time_ago(time)
      return "—" unless time
      tag.time("#{time_ago_in_words(time)} ago", datetime: time.utc.iso8601, title: time.utc.iso8601)
    end

    def pretty_json(value)
      tag.pre(JSON.pretty_generate(value.as_json), class: "json")
    end

    def nav_link(label, path, active)
      link_to label, path, class: ("active" if active)
    end

    def actor_display(event)
      event.actor_label.presence || (event.actor_id && "#{event.actor_type}##{event.actor_id}") || "—"
    end

    def operator_label(op)
      Sentinel::Conditions::OPERATORS[op.to_s] || op
    end

    def condition_tree_text(tree, depth = 0)
      tree = Sentinel::Conditions.normalize(tree)
      children = Array(tree["conditions"])
      return tag.em("matches every event") if children.empty? && depth.zero?

      tag.div(class: "cond-group") do
        safe_join([
          tag.div(tree["match"].to_s.presence || "all", class: "cond-mode"),
          *children.map do |c|
            c = Sentinel::Conditions.normalize(c)
            if Sentinel::Conditions.group?(c)
              condition_tree_text(c, depth + 1)
            else
              tag.div(class: "cond-leaf") do
                safe_join([ tag.code(c["field"]), " ", operator_label(c["operator"]), " ",
                            (tag.code(Array(c["value"]).join(", ")) unless Sentinel::Conditions::UNARY_OPERATORS.include?(c["operator"])) ].compact)
              end
            end
          end
        ])
      end
    end

    def explanation_tree(node)
      if node[:type] == :group
        tag.div(class: "cond-group #{node[:result] ? "pass" : "fail"}") do
          safe_join([
            tag.div("#{node[:match]} #{node[:result] ? "✓" : "✗"}", class: "cond-mode"),
            *node[:children].map { |child| explanation_tree(child) }
          ])
        end
      else
        tag.div(class: "cond-leaf #{node[:result] ? "pass" : "fail"}") do
          safe_join([
            (node[:result] ? "✓ " : "✗ "), tag.code(node[:field]), " ", operator_label(node[:operator]), " ",
            (tag.code(Array(node[:value]).join(", ")) unless Sentinel::Conditions::UNARY_OPERATORS.include?(node[:operator])),
            tag.span(" (actual: #{node[:actual].nil? ? "nil" : node[:actual].to_json})", class: "muted")
          ].compact)
        end
      end
    end

    def rule_field_errors(rule, attribute)
      messages = rule.errors[attribute]
      return "" if messages.empty?
      tag.div(messages.to_sentence, class: "field-error")
    end
  end
end
