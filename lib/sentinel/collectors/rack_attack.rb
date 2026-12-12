module Sentinel
  module Collectors
    # Rack::Attack throttle / blocklist / track hits become "rack_attack.<type>" events.
    module RackAttack
      module_function

      def install
        return if @installed

        ActiveSupport::Notifications.subscribe(/\.rack_attack\z/) do |*args|
          event = ActiveSupport::Notifications::Event.new(*args)
          request = event.payload[:request]
          next unless request

          type = request.env["rack.attack.match_type"] || event.name.split(".").first
          next if type.to_s == "safelist"

          Sentinel.track(
            "rack_attack.#{type}",
            outcome: "failure",
            request: request,
            metadata: { "matched" => request.env["rack.attack.matched"]&.to_s }.compact
          )
        end
        @installed = true
      end
    end
  end
end
