Sentinel.configure do |config|
  # Protect the web UI. Required outside development/test.
  # config.authenticate = -> { current_user&.admin? }
  #
  # Or use HTTP Basic Auth:
  # config.http_basic_auth_user = ENV["SENTINEL_USER"]
  # config.http_basic_auth_password = ENV["SENTINEL_PASSWORD"]

  # Where raw events are stored.
  # :active_record (default) | :none | custom Sentinel::EventStore::Base subclass
  config.event_store = :active_record

  # Evaluate rules in ActiveJob (recommended) or inline at the end of the request.
  config.async = true
  config.queue_name = :default

  # How long raw events are kept when running Sentinel::PruneJob / rake sentinel:prune.
  config.retention = 14.days

  # Alert notifications (any object responding to #call(alert)).
  # config.notifiers = [
  #   Sentinel::Notifiers::Log.new,
  #   Sentinel::Notifiers::Slack.new(webhook_url: ENV["SLACK_SECURITY_WEBHOOK"], min_severity: "medium"),
  #   Sentinel::Notifiers::Webhook.new(url: ENV["SENTINEL_WEBHOOK_URL"]),
  #   Sentinel::Notifiers::Email.new(to: "security@example.com", from: "sentinel@example.com")
  # ]

  # Base URL of the mounted engine, used for links in notifications.
  # config.ui_base_url = "https://app.example.com/sentinel"

  # Optional response buttons on alert pages:
  # config.block_ip_handler = ->(ip, alert) { ... }
  # config.lock_actor_handler = ->(actor_id, alert) { ... }

  # IP intelligence & reputation lookup (used in the UI and optionally on events).
  # Defaults to :rdap (zero-key RDAP + reverse DNS). Also supports :local, :none,
  # a single provider, or an array of providers merged in order:
  # config.ip_intel_provider = [
  #   Sentinel::IpIntel::Ipinfo.new(token: ENV["IPINFO_TOKEN"]),
  #   Sentinel::IpIntel::AbuseIpdb.new(api_key: ENV["ABUSEIPDB_API_KEY"])
  # ]
  # config.ip_intel_cache_ttl = 6.hours
  # Attach metadata.ip_intel to events before rule evaluation (default: false):
  # config.enrich_events_with_ip_intel = false
end
