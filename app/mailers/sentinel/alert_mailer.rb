module Sentinel
  class AlertMailer < ApplicationMailer
    def alert
      @alert = params[:alert]
      @url = params[:url]
      options = { to: params[:to], subject: "[Sentinel] #{@alert.severity.upcase}: #{@alert.title}" }
      options[:from] = params[:from] if params[:from]
      mail(options)
    end
  end
end
