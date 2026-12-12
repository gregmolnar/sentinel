module Sentinel
  # Opens a per-request event buffer, emits an "http.request" event for the
  # request, attributes buffered events to the signed in actor and hands
  # everything to the processor once the response has been produced.
  class Middleware
    def initialize(app)
      @app = app
    end

    def call(env)
      return @app.call(env) unless Sentinel.enabled?

      request = ActionDispatch::Request.new(env)
      return @app.call(env) if Sentinel.config.ignored_path?(request.path)

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      Buffer.start(request)
      status = nil
      exception = nil

      begin
        response = @app.call(env)
        status = response[0].to_i
        response
      rescue Exception => e # rubocop:disable Lint/RescueException
        exception = e
        status = ActionDispatch::ExceptionWrapper.status_code_for_exception(e.class.name)
        raise
      end
    ensure
      finish(request, status, exception, started) if started
    end

    private

    def finish(request, status, exception, started)
      events = Buffer.finish
      return if engine_request?(request)

      actor = resolve_actor(request)
      events.each { |e| e.actor = actor if actor && !e.actor? }

      if exception
        exception.instance_variable_set(:@__sentinel_reported, true)
        events << error_event(request, exception, actor)
      end

      events.unshift(request_event(request, status, exception, actor, started)) if Sentinel.config.track_requests

      Sentinel.dispatch(events)
    rescue => e
      Sentinel.logger.error("[Sentinel] middleware failed: #{e.class}: #{e.message}")
    end

    def request_event(request, status, exception, actor, started)
      params = request.path_parameters
      # A nil status means the request was unwound by throw (e.g. warden :warden).
      warden_halt = status.nil? && exception.nil?
      metadata = {
        "controller" => params[:controller],
        "action" => params[:action],
        "format" => request.format&.to_sym&.to_s,
        "duration_ms" => ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round(1),
        "referer" => request.referer.to_s.first(512).presence,
        "exception" => exception&.class&.name,
        "warden_halt" => (true if warden_halt)
      }
      metadata["params"] = filtered_params(request) if Sentinel.config.capture_params

      event = Event.new(name: "http.request", status: status || (warden_halt ? 401 : nil), metadata: metadata.compact)
      event.actor = actor if actor
      event.outcome = outcome_for(event.status)
      Buffer.apply_request(event, request)
    end

    def error_event(request, exception, actor)
      event = Event.new(
        name: "app.error",
        outcome: "failure",
        metadata: {
          "error_class" => exception.class.name,
          "message" => exception.message.to_s.first(500),
          "handled" => false,
          "source" => "request"
        }
      )
      event.actor = actor if actor
      Buffer.apply_request(event, request)
    end

    def outcome_for(status)
      return nil if status.nil?
      status < 400 ? "success" : "failure"
    end

    def engine_request?(request)
      controller = request.controller_instance
      controller.is_a?(Sentinel::ApplicationController)
    rescue NameError
      false
    end

    def resolve_actor(request)
      Sentinel.config.actor_resolver&.call(request)
    rescue => e
      Sentinel.logger.debug("[Sentinel] actor resolver failed: #{e.class}: #{e.message}")
      nil
    end

    def filtered_params(request)
      filter = ActiveSupport::ParameterFilter.new(Rails.application.config.filter_parameters)
      filter.filter(request.filtered_parameters.except("controller", "action")).to_h.first(50).to_h
    rescue StandardError
      nil
    end
  end
end
