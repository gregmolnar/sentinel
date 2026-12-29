module Sentinel
  # Starting points offered in the UI when creating a rule.
  module RuleTemplates
    def self.cond(field, operator, value = nil)
      { "field" => field, "operator" => operator, "value" => value }.compact
    end

    ALL = [
      {
        key: "brute_force_ip",
        name: "Brute force login from one IP",
        description: "Many failed logins from the same IP address.",
        severity: "high", event_name: "auth.login",
        conditions: { "match" => "all", "conditions" => [ cond("outcome", "eq", "failure") ] },
        threshold: 10, window_seconds: 300, group_by: "ip", suppress_seconds: 3600
      },
      {
        key: "account_under_attack",
        name: "Account under attack",
        description: "Repeated failed logins against a single account.",
        severity: "high", event_name: "auth.login",
        conditions: { "match" => "all", "conditions" => [ cond("outcome", "eq", "failure"), cond("metadata.login", "exists") ] },
        threshold: 5, window_seconds: 900, group_by: "metadata.login", suppress_seconds: 3600
      },
      {
        key: "access_denied_burst",
        name: "Burst of 401/403 responses",
        description: "One IP repeatedly hitting things it is not allowed to see.",
        severity: "medium", event_name: "http.request",
        conditions: { "match" => "all", "conditions" => [ cond("status", "in", "401,403") ] },
        threshold: 20, window_seconds: 300, group_by: "ip", suppress_seconds: 3600
      },
      {
        key: "not_found_scan",
        name: "404 scanning",
        description: "Lots of 404s from one IP usually means a vulnerability scanner.",
        severity: "low", event_name: "http.request",
        conditions: { "match" => "all", "conditions" => [ cond("status", "eq", "404") ] },
        threshold: 50, window_seconds: 300, group_by: "ip", suppress_seconds: 3600
      },
      {
        key: "high_request_rate",
        name: "High request rate from one IP",
        description: "Unusually many requests from the same IP address, such as scraping or a flood. Tune the threshold to your traffic.",
        severity: "medium", event_name: "http.request",
        conditions: { "match" => "all", "conditions" => [] },
        threshold: 300, window_seconds: 60, group_by: "ip", suppress_seconds: 3600
      },
      {
        key: "suspicious_paths",
        name: "Probing for sensitive files",
        description: "Requests for well-known sensitive paths (.env, .git, wp-admin, path traversal).",
        severity: "medium", event_name: "http.request",
        conditions: { "match" => "all", "conditions" => [
          cond("path", "matches", '(\.env|\.git/|wp-admin|wp-login|phpmyadmin|\.\./|/etc/passwd|\.aws/credentials)')
        ] },
        threshold: 3, window_seconds: 600, group_by: "ip", suppress_seconds: 3600
      },
      {
        key: "server_error_spike",
        name: "Server error spike",
        description: "Many 5xx responses across the app.",
        severity: "high", event_name: "http.request",
        conditions: { "match" => "all", "conditions" => [ cond("status", "gte", "500") ] },
        threshold: 25, window_seconds: 300, group_by: "", suppress_seconds: 1800
      },
      {
        key: "csrf_failures",
        name: "CSRF token failures",
        description: "Repeated invalid authenticity tokens can indicate a CSRF attempt or a scripted client.",
        severity: "medium", event_name: "http.request",
        conditions: { "match" => "all", "conditions" => [
          cond("metadata.exception", "eq", "ActionController::InvalidAuthenticityToken")
        ] },
        threshold: 5, window_seconds: 600, group_by: "ip", suppress_seconds: 3600
      },
      {
        key: "admin_granted",
        name: "Admin privileges granted",
        description: "A record gained admin rights (requires include Sentinel::Audited on the model).",
        severity: "critical", event_name: "model.updated",
        conditions: { "match" => "any", "conditions" => [
          cond("metadata.changes.admin.1", "eq", "true"),
          cond("metadata.changes.role.1", "eq", "admin")
        ] },
        threshold: 1, window_seconds: 60, group_by: "metadata.record_id", suppress_seconds: 0
      },
      {
        key: "unhandled_exception",
        name: "New unhandled exception",
        description: "An unhandled exception class was raised.",
        severity: "low", event_name: "app.error",
        conditions: { "match" => "all", "conditions" => [ cond("metadata.handled", "eq", "false") ] },
        threshold: 1, window_seconds: 60, group_by: "metadata.error_class", suppress_seconds: 86_400
      },
      {
        key: "rack_attack_blocklist",
        name: "Rack::Attack blocklist hits",
        description: "Requests rejected by a Rack::Attack blocklist.",
        severity: "medium", event_name: "rack_attack.blocklist",
        conditions: { "match" => "all", "conditions" => [] },
        threshold: 10, window_seconds: 600, group_by: "ip", suppress_seconds: 3600
      }
    ].freeze

    def self.all
      ALL
    end

    def self.find(key)
      ALL.find { |t| t[:key] == key.to_s }
    end
  end
end
