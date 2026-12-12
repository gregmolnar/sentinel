require "ipaddr"
require "json"
require "digest"
require "net/http"
require "resolv"
require "uri"

require "sentinel/version"
require "sentinel/duration"
require "sentinel/actor"
require "sentinel/event"
require "sentinel/conditions"
require "sentinel/buffer"
require "sentinel/event_store/base"
require "sentinel/event_store/null"
require "sentinel/event_store/active_record"
require "sentinel/notifiers/base"
require "sentinel/notifiers/log"
require "sentinel/notifiers/webhook"
require "sentinel/notifiers/slack"
require "sentinel/notifiers/email"
require "sentinel/ip_intel/result"
require "sentinel/ip_intel/base"
require "sentinel/ip_intel/local"
require "sentinel/ip_intel/rdap"
require "sentinel/ip_intel/abuse_ipdb"
require "sentinel/ip_intel/ipinfo"
require "sentinel/ip_intel/composite"
require "sentinel/ip_intel"
require "sentinel/parry_integration"
require "sentinel/configuration"
require "sentinel/counter"
require "sentinel/rule_set"
require "sentinel/alert_recorder"
require "sentinel/processor"
require "sentinel/rule_tester"
require "sentinel/rule_templates"
require "sentinel/sigma_importer"
require "sentinel/sigma_exporter"
require "sentinel/middleware"
require "sentinel/collectors/errors"
require "sentinel/collectors/warden"
require "sentinel/collectors/rack_attack"
require "sentinel/engine"

module Sentinel
  class Error < StandardError; end

  class << self
    def config
      @config ||= Configuration.new
    end

    def configure
      yield config
    end

    def reset_config!
      @config = Configuration.new
    end

    def enabled?
      config.enabled
    end

    def logger
      config.logger || (defined?(Rails) && Rails.logger) || Logger.new($stdout)
    end

    # Record a security relevant event.
    #
    #   Sentinel.track("export.csv", actor: current_user, metadata: { rows: 50_000 })
    #
    # Inside a web request the event is enriched with the request context
    # (IP, user agent, request id, path) and evaluated when the request
    # finishes. Outside a request it is dispatched straight away.
    def track(name, request: nil, **attributes)
      return unless enabled?

      event = Event.new(name: name, **attributes)
      if request
        Buffer.apply_request(event, request)
      else
        Buffer.apply_context(event)
      end

      if Buffer.active?
        Buffer.push(event)
      else
        dispatch([ event ])
      end
      event
    rescue => e
      logger.error("[Sentinel] failed to track #{name.inspect}: #{e.class}: #{e.message}")
      nil
    end

    # Hands events over to the processor, either through ActiveJob or inline.
    def dispatch(events)
      events = Array(events).compact
      return if events.empty?

      if config.async
        Sentinel::EvaluateJob.set(queue: config.queue_name).perform_later(events.map(&:to_h))
      else
        Processor.call(events)
      end
    rescue => e
      logger.error("[Sentinel] failed to dispatch events: #{e.class}: #{e.message}")
    end

    def event_store
      config.event_store
    end

    def counter_store
      config.counter_store
    end

    def lookup_ip(ip, refresh: false)
      IpIntel.lookup(ip, refresh: refresh)
    end
  end
end
