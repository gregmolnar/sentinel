module Sentinel
  class NotesController < ApplicationController
    def create
      alert = Sentinel::Alert.find(params[:alert_id])
      note = alert.notes.build(body: params.dig(:note, :body), author: sentinel_user, kind: "comment")
      if note.save
        redirect_to alert_path(alert, anchor: "notes"), notice: "Note added."
      else
        redirect_to alert_path(alert, anchor: "notes"), alert: note.errors.full_messages.to_sentence
      end
    end
  end
end
