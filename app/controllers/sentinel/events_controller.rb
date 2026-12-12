module Sentinel
  class EventsController < ApplicationController
    PER_PAGE = 100
    RANGES = { "1h" => 1.hour, "24h" => 24.hours, "7d" => 7.days, "30d" => 30.days }.freeze

    before_action :require_searchable_store

    def index
      @filters = params.permit(:name, :ip, :actor, :path, :outcome, :request_id, :range, :before_id).to_h.symbolize_keys
      search = @filters.slice(:name, :ip, :actor, :path, :outcome, :before_id)
      search.merge!(field: "request_id", value: @filters[:request_id]) if @filters[:request_id].present?
      search[:since] = RANGES[@filters[:range]].ago if RANGES.key?(@filters[:range])
      @events = Sentinel.event_store.search(**search, limit: PER_PAGE)
      @next_before_id = @events.last&.id if @events.size == PER_PAGE
    end

    def show
      @event = Sentinel.event_store.find(params[:id])
      raise ActiveRecord::RecordNotFound, "event not found" unless @event
      @ip_intel = Sentinel::IpIntel.cached(@event.ip) if @event.ip.present?
    end

    private

    def require_searchable_store
      return if Sentinel.event_store.searchable?

      render :unavailable
    end
  end
end
