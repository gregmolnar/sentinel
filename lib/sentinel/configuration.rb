module Sentinel
  class Configuration
    # Master switch.
    attr_accessor :enabled
    # Evaluate rules in ActiveJob (true) or inline at the end of the request (false).
    attr_accessor :async
    attr_accessor :queue_name
    # Emit an "http.request" event for every request that reaches the app.
    attr_accessor :track_requests
    # Paths (strings = prefixes, or regexps) that are never tracked.
    attr_accessor :ignored_paths
    # Which events get written to the event store: :all, :none, or a proc(event) -> bool.
    attr_accessor :persist_events
    # How long raw events are kept (Sentinel::PruneJob / rake sentinel:prune).
    attr_accessor :retention
    # How long resolved/false-positive alerts are kept. nil keeps them forever.
    attr_accessor :alert_retention
    # proc(request) -> actor object for the current request.
    attr_accessor :actor_resolver
    # Block instance_exec'd in the UI controllers. Access is granted only when it returns
    # a truthy value; false or nil is answered with 403 unless the block rendered or redirected.
    attr_accessor :authenticate
    # HTTP basic auth for the UI, as an alternative to +authenticate+.
    attr_accessor :http_basic_auth_user, :http_basic_auth_password
    # proc(controller) -> string identifying who is using the UI (for notes and rule history).
    attr_accessor :current_user_label
    # The UI controllers inherit from this class.
    attr_accessor :base_controller_class
    # Objects responding to #call(alert).
    attr_accessor :notifiers
    # Absolute URL where the engine is mounted, used for links in notifications.
    attr_accessor :ui_base_url
    # Seconds between checks for rule changes.
    attr_accessor :rule_cache_ttl
    attr_accessor :max_events_per_request
    # Request parameters are not captured unless enabled (they are filtered with filter_parameters).
    attr_accessor :capture_params
    # Hooks surfaced as buttons on alerts. proc(value, alert).
    attr_accessor :block_ip_handler, :lock_actor_handler
    # IP intelligence & reputation settings.
    attr_accessor :ip_intel_cache_ttl, :enrich_events_with_ip_intel
    attr_accessor :logger

    def initialize
      @enabled = true
      @async = true
      @queue_name = :default
      @track_requests = true
      @ignored_paths = [ "/assets/", "/up", "/rails/active_storage/", "/cable", "/favicon.ico" ]
      @persist_events = :all
      @retention = 14.days
      @alert_retention = nil
      @actor_resolver = method(:default_actor)
      @authenticate = nil
      @current_user_label = method(:default_user_label)
      @base_controller_class = "ActionController::Base"
      @notifiers = [ Notifiers::Log.new ]
      @rule_cache_ttl = 5
      @max_events_per_request = 100
      @capture_params = false
      @event_store = :active_record
      @ip_intel_provider = :rdap
      @ip_intel_cache_ttl = 6.hours
      @enrich_events_with_ip_intel = false
    end

    def event_store=(store)
      @event_store = store
      @event_store_instance = nil
    end

    def event_store
      @event_store_instance ||=
        case @event_store
        when nil, :active_record, "active_record" then EventStore::ActiveRecord.new
        when :null, :none, false, "null", "none" then EventStore::Null.new
        when Class then @event_store.new
        else @event_store
        end
    end

    def ip_intel_provider=(provider)
      @ip_intel_provider = provider
      @ip_intel_provider_instance = nil
    end

    def ip_intel_provider
      @ip_intel_provider_instance ||=
        case @ip_intel_provider
        when nil, false, :none, "none" then nil
        when :rdap, "rdap" then IpIntel::Rdap.new
        when :local, "local" then IpIntel::Local.new
        when Array then IpIntel::Composite.new(@ip_intel_provider)
        when Class then @ip_intel_provider.new
        else @ip_intel_provider
        end
    end

    attr_writer :ip_intel_cache_store

    def ip_intel_cache_store
      @ip_intel_cache_store ||= counter_store
    end

    attr_writer :counter_store

    # Sliding window counters. Any ActiveSupport::Cache store with atomic
    # #increment works; use Redis, Memcached or Solid Cache in multi-process setups.
    def counter_store
      @counter_store ||= begin
        store = defined?(Rails) && Rails.respond_to?(:cache) ? Rails.cache : nil
        if store.nil? || store.is_a?(ActiveSupport::Cache::NullStore)
          ActiveSupport::Cache::MemoryStore.new(size: 32.megabytes)
        else
          store
        end
      end
    end

    def persist?(event)
      case persist_events
      when :all, true then true
      when :none, false, nil then false
      else persist_events.call(event)
      end
    end

    def ignored_path?(path)
      ignored_paths.any? do |matcher|
        matcher.is_a?(Regexp) ? matcher.match?(path) : path.start_with?(matcher)
      end
    end

    private

    def default_actor(request)
      controller = request.controller_instance
      if controller.respond_to?(:current_user, true)
        user = controller.send(:current_user)
        return user if user
      end
      if defined?(::Current) && ::Current.respond_to?(:user)
        user = ::Current.user
        return user if user
      end
      warden = request.env["warden"]
      warden&.user(run_callbacks: false)
    rescue StandardError
      nil
    end

    def default_user_label(controller)
      user = controller.respond_to?(:current_user, true) ? controller.send(:current_user) : nil
      user ? Actor.describe(user).last : nil
    rescue StandardError
      nil
    end
  end
end
