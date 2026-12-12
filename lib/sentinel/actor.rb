module Sentinel
  # Turns "whoever did it" (a user record, a string, a hash) into the
  # actor_type / actor_id / actor_label triple stored on events.
  module Actor
    LABEL_METHODS = %i[email email_address username login name].freeze

    module_function

    def describe(actor)
      case actor
      when nil
        [ nil, nil, nil ]
      when String, Symbol
        [ nil, nil, actor.to_s ]
      when Hash
        h = actor.transform_keys(&:to_s)
        [ h["type"], h["id"]&.to_s, h["label"] ]
      else
        type = actor.class.name
        id = actor.respond_to?(:id) ? actor.id&.to_s : nil
        [ type, id, label_for(actor) || "#{type}##{id}" ]
      end
    end

    def label_for(actor)
      LABEL_METHODS.each do |m|
        next unless actor.respond_to?(m)
        value = actor.public_send(m)
        return value.to_s if value.present?
      end
      nil
    end
  end
end
