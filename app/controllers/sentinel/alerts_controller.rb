module Sentinel
  class AlertsController < ApplicationController
    PER_PAGE = 50

    before_action :set_alert, only: %i[show update block_ip lock_actor]

    def index
      @status = params[:status].presence || "active"
      scope = Sentinel::Alert.includes(:rule).recent_first
      scope = @status == "active" ? scope.active : scope.where(status: @status) unless @status == "all"
      scope = scope.where(severity: params[:severity]) if params[:severity].present?
      scope = scope.where(rule_id: params[:rule_id]) if params[:rule_id].present?
      scope = params[:dry_run] == "1" ? scope.where(dry_run: true) : scope.where(dry_run: false)
      @page = [ params[:page].to_i, 1 ].max
      @alerts = scope.offset((@page - 1) * PER_PAGE).limit(PER_PAGE + 1).to_a
      @next_page = @alerts.size > PER_PAGE
      @alerts = @alerts.first(PER_PAGE)
      @rules = Sentinel::Rule.order(:name).pluck(:name, :id)
    end

    def show
      @related_events = @alert.related_events
      @alert_ip = @alert.events.last&.ip.presence || (@alert.group_value if Sentinel::IpIntel.valid_ip?(@alert.group_value))
      @ip_intel = Sentinel::IpIntel.cached(@alert_ip) if @alert_ip.present?
    end

    def update
      if params[:status].present?
        @alert.transition_to!(params[:status], by: sentinel_user, note: params[:note])
        flash[:notice] = "Alert marked as #{params[:status].humanize.downcase}."
      elsif params.key?(:assignee)
        @alert.assign!(params[:assignee], by: sentinel_user)
        flash[:notice] = "Assignment updated."
      end
      redirect_back_or_to alert_path(@alert)
    rescue ArgumentError => e
      redirect_to alert_path(@alert), alert: e.message
    end

    def block_ip
      value = params[:value]
      if value.blank?
        redirect_to alert_path(@alert), alert: "No IP address provided."
        return
      end

      if Sentinel::ParryIntegration.available?
        Sentinel::ParryIntegration.block!(value)
        Sentinel.config.block_ip_handler&.call(value, @alert)
        resolve_with_note!("Blocked host via Parry: #{value}")
        redirect_to alert_path(@alert), notice: "Host #{value} blocked via Parry."
      else
        run_handler(Sentinel.config.block_ip_handler, value, "Block IP", resolve: true)
      end
    rescue => e
      redirect_to alert_path(@alert), alert: "Block host failed: #{e.message}"
    end

    def lock_actor
      run_handler(Sentinel.config.lock_actor_handler, params[:value], "Lock actor")
    end

    private

    def set_alert
      @alert = Sentinel::Alert.find(params[:id])
    end

    def resolve_with_note!(note_body)
      if @alert.status == "resolved"
        @alert.notes.create!(kind: "status", author: sentinel_user, body: note_body)
      else
        @alert.transition_to!("resolved", by: sentinel_user, note: note_body)
      end
    end

    def run_handler(handler, value, label, resolve: false)
      if handler.nil? || value.blank?
        redirect_to alert_path(@alert), alert: "#{label} is not configured."
        return
      end

      handler.call(value, @alert)
      note_body = "#{label}: #{value}"
      if resolve
        resolve_with_note!(note_body)
      else
        @alert.notes.create!(kind: "status", author: sentinel_user, body: note_body)
      end
      redirect_to alert_path(@alert), notice: "#{label} executed for #{value}."
    rescue => e
      redirect_to alert_path(@alert), alert: "#{label} failed: #{e.message}"
    end
  end
end
