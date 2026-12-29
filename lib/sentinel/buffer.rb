module Sentinel
  # Per-request (per-execution) buffer. Events tracked during a request are
  # collected here and evaluated together once the response is ready, so the
  # request itself only pays for an array push.
  module Buffer
    Context = Struct.new(:ip, :user_agent, :request_id, :path, :http_method, keyword_init: true)

    STATE_KEY = :sentinel_buffer

    module_function

    def start(request)
      state[:events] = []
      state[:context] = context_for(request)
    end

    def active?
      !state[:events].nil?
    end

    def push(event)
      events = state[:events]
      return unless events
      return if events.size >= Sentinel.config.max_events_per_request

      events << event
    end

    def context
      state[:context]
    end

    def finish
      events = state[:events] || []
      clear
      events
    end

    def clear
      state.delete(:events)
      state.delete(:context)
    end

    def apply_context(event)
      apply(event, context)
    end

    def apply_request(event, request)
      # Accept a Rack env or any Rack::Request (Rack::Attack passes its own subclass, which
      # has no #remote_ip or #request_id).
      env = request.is_a?(Hash) ? request : request.env
      request = ActionDispatch::Request.new(env) unless request.is_a?(ActionDispatch::Request)
      apply(event, context_for(request))
    end

    def apply(event, ctx)
      return event unless ctx

      event.ip ||= ctx.ip
      event.user_agent ||= ctx.user_agent
      event.request_id ||= ctx.request_id
      event.path ||= ctx.path
      event.http_method ||= ctx.http_method
      event
    end

    def context_for(request)
      Context.new(
        ip: safe { request.remote_ip },
        user_agent: request.user_agent.to_s.first(512).presence,
        request_id: request.request_id,
        path: request.path.to_s.first(2048),
        http_method: request.request_method
      )
    end

    def safe
      yield
    rescue StandardError
      nil
    end

    def state
      ActiveSupport::IsolatedExecutionState[STATE_KEY] ||= {}
    end
  end
end
