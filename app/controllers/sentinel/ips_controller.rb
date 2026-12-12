module Sentinel
  class IpsController < ApplicationController
    before_action :set_ip, only: %i[show intel refresh block]

    def index
      if params[:ip].present?
        normalized = Sentinel::IpIntel.normalize_ip(params[:ip])
        if normalized
          redirect_to ip_path(normalized)
          return
        else
          flash.now[:alert] = "#{params[:ip].inspect} is not a valid IPv4 or IPv6 address."
        end
      end

      @top_ips = Sentinel.event_store.searchable? ? Sentinel.event_store.stats(since: 24.hours.ago).fetch(:top_ips, {}) : {}
    end

    def show
      @intel = Sentinel::IpIntel.cached(@ip)
      @events = Sentinel.event_store.searchable? ? Sentinel.event_store.search(ip: @ip, limit: 50) : []
      @alerts = Sentinel::Alert.includes(:rule).where(group_value: @ip).recent_first.limit(25)
      @distinct_actors = @events.filter_map { |e| e.actor_label.presence || e.actor_id.presence }.uniq
    end

    def intel
      intel = Sentinel::IpIntel.lookup(@ip)
      if intel
        render partial: "sentinel/ips/card", locals: { intel: intel, ip: @ip, link_to_detail: params[:link_to_detail] != "0" }, layout: false
      else
        head :no_content
      end
    end

    def refresh
      Sentinel::IpIntel.lookup(@ip, refresh: true)
      redirect_to ip_path(@ip), notice: "IP intelligence refreshed for #{@ip}."
    end

    def block
      if Sentinel::ParryIntegration.available?
        Sentinel::ParryIntegration.block!(@ip)
        Sentinel.config.block_ip_handler&.call(@ip, nil)
        redirect_back_or_to ip_path(@ip), notice: "Host #{@ip} blocked via Parry."
        return
      end

      handler = Sentinel.config.block_ip_handler
      if handler.nil?
        redirect_back_or_to ip_path(@ip), alert: "Block IP handler is not configured."
        return
      end

      handler.call(@ip, nil)
      redirect_back_or_to ip_path(@ip), notice: "Block IP executed for #{@ip}."
    rescue => e
      redirect_back_or_to ip_path(@ip), alert: "Block host failed: #{e.message}"
    end

    private

    def set_ip
      @ip = Sentinel::IpIntel.normalize_ip(params[:id])
      return if @ip

      redirect_to ips_path, alert: "#{params[:id].inspect} is not a valid IPv4 or IPv6 address."
    end
  end
end
