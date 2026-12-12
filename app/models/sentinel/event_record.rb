module Sentinel
  # Storage model for the default ActiveRecord event store. Detection never
  # reads from here; use Sentinel::Event (the PORO) everywhere else.
  class EventRecord < ApplicationRecord
    self.table_name = "sentinel_events"

    def to_event
      event = Sentinel::Event.new(
        name: name, occurred_at: occurred_at, metadata: metadata || {},
        ip: ip, actor_type: actor_type, actor_id: actor_id, actor_label: actor_label,
        outcome: outcome, request_id: request_id, http_method: http_method,
        path: path, status: status, user_agent: user_agent
      )
      event.id = id
      event
    end
  end
end
