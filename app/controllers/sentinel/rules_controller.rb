module Sentinel
  class RulesController < ApplicationController
    before_action :set_rule, only: %i[show edit update destroy toggle test clone export]
    before_action :load_field_hints, only: %i[new edit create update import clone]

    def index
      @rules = Sentinel::Rule.order(enabled: :desc, name: :asc)
      @active_alert_counts = Sentinel::Alert.live.active.group(:rule_id).count
    end

    def templates
      @templates = Sentinel::RuleTemplates.all
      @existing = Sentinel::Rule.where.not(template_key: nil).pluck(:template_key)
    end

    def import
      return unless request.post?

      yaml = uploaded_sigma_yaml
      @yaml = yaml
      entries = Sentinel::SigmaImporter.parse(yaml, enabled: params[:enable] == "1")
      warnings = entries.flat_map(&:warnings).uniq

      if params[:mode] == "preview" && entries.size == 1
        @rule = entries.first.rule
        flash.now[:notice] = "Converted Sigma rule. Review the fields and conditions below, then click Create rule."
        flash.now[:alert] = warnings.join(" ") if warnings.any?
        render :new
        return
      end

      saved = []
      failed = []
      entries.each do |entry|
        if entry.rule.save
          saved << entry.rule
        else
          failed << "#{entry.rule.name}: #{entry.rule.errors.full_messages.to_sentence}"
        end
      end

      if failed.any?
        @import_errors = failed
        @import_warnings = warnings
        flash.now[:notice] = "Imported #{saved.size} rule(s)." if saved.any?
        render :import, status: :unprocessable_entity
      elsif saved.size == 1
        msg = "Imported Sigma rule."
        msg += " Warnings: #{warnings.join(" ")}" if warnings.any?
        redirect_to rule_path(saved.first), notice: msg
      else
        msg = "Imported #{saved.size} Sigma rules."
        msg += " Warnings: #{warnings.join(" ")}" if warnings.any?
        redirect_to rules_path, notice: msg
      end
    rescue Sentinel::Error => e
      @import_errors = [ e.message ]
      render :import, status: :unprocessable_entity
    end

    def show
      @versions = @rule.versions.limit(20)
      @sample_json = params[:sample].presence || default_sample_json
    end

    def new
      @rule = params[:template].present? ? Sentinel::Rule.from_template(params[:template]) : Sentinel::Rule.new
      @rule.event_name = params[:event_name] if params[:event_name].present?
      @rule.enabled = false if params[:template].blank? && params[:event_name].blank?
    end

    def create
      @rule = Sentinel::Rule.new(rule_params)
      if @rule.save
        redirect_to rule_path(@rule), notice: "Rule created."
      else
        render :new, status: :unprocessable_entity
      end
    end

    def edit
    end

    def update
      if @rule.update(rule_params)
        redirect_to rule_path(@rule), notice: "Rule saved (version #{@rule.version})."
      else
        render :edit, status: :unprocessable_entity
      end
    end

    def destroy
      @rule.destroy!
      redirect_to rules_path, notice: "Rule deleted."
    end

    def toggle
      @rule.update!(enabled: !@rule.enabled)
      redirect_back_or_to rules_path, notice: "#{@rule.name} #{@rule.enabled ? "enabled" : "disabled"}."
    end

    def clone
      source_name = @rule.name
      @rule = @rule.build_clone
      flash.now[:notice] = "Cloned from #{source_name}. Review and click Create rule."
      render :new
    end

    def export
      yaml = Sentinel::SigmaExporter.export(@rule)
      send_data yaml,
        filename: Sentinel::SigmaExporter.filename(@rule),
        type: "application/x-yaml; charset=utf-8",
        disposition: "attachment"
    end

    def test
      tester = Sentinel::RuleTester.new(@rule)
      @versions = @rule.versions.limit(20)
      @sample_json = params[:sample].presence || default_sample_json

      if params[:mode] == "sample"
        begin
          @sample_result = tester.against_event(Sentinel::Event.from_h(JSON.parse(@sample_json)))
        rescue JSON::ParserError, KeyError, ArgumentError => e
          @sample_error = "Could not read the sample event: #{e.message}"
        end
      else
        @recent_result = tester.against_recent
        @recent_unavailable = @recent_result.nil?
      end
      render :show
    end

    private

    def set_rule
      @rule = Sentinel::Rule.find(params[:id])
    end

    def uploaded_sigma_yaml
      file = params[:file]
      if file.respond_to?(:read)
        file.read.to_s.force_encoding("UTF-8")
      else
        params[:yaml].to_s
      end
    end

    def rule_params
      params.require(:rule).permit(:name, :description, :enabled, :dry_run, :notify, :severity, :event_name,
                                   :conditions_json, :threshold, :window, :group_by, :suppress, :template_key)
    end

    def load_field_hints
      store = Sentinel.event_store
      recent = store.searchable? ? store.search(limit: 300) : []
      @known_event_names = (recent.map(&:name) + %w[http.request auth.login auth.logout app.error model.created model.updated model.destroyed]).uniq.sort
      @known_fields = (Sentinel::Event::STANDARD_FIELDS + recent.flat_map(&:field_paths)).uniq.sort
    rescue => e
      Sentinel.logger.debug("[Sentinel] field hints failed: #{e.message}")
      @known_event_names = []
      @known_fields = Sentinel::Event::STANDARD_FIELDS
    end

    def default_sample_json
      sample = Sentinel::Event.new(
        name: @rule.event_name.to_s.split(",").first.to_s.delete("*").presence || "http.request",
        ip: "203.0.113.7", outcome: "failure", path: "/login", http_method: "POST", status: 401,
        actor_label: "alice@example.com", metadata: { "login" => "alice@example.com" }
      )
      JSON.pretty_generate(sample.to_h.except("occurred_at"))
    end
  end
end
