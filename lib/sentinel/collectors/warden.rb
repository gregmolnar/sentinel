module Sentinel
  module Collectors
    # Login success/failure and logout events for Warden based auth (Devise).
    module Warden
      LOGIN_KEYS = %w[email email_address login username].freeze

      module_function

      def install
        return unless defined?(::Warden::Manager)
        return if @installed

        # Hooks run inside the host app's sign in/out flow: a failure here must never block it.
        ::Warden::Manager.after_authentication do |user, auth, opts|
          Collectors::Warden.safely do
            Sentinel.track(
              "auth.login",
              outcome: "success",
              actor: user,
              request: ActionDispatch::Request.new(auth.env),
              metadata: {
                "scope" => opts[:scope]&.to_s,
                "strategy" => Collectors::Warden.strategy_label(auth.winning_strategy)
              }.compact
            )
          end
        end

        ::Warden::Manager.before_failure do |env, opts|
          Collectors::Warden.safely do
            request = ActionDispatch::Request.new(env)
            next unless request.post? || request.put? || request.patch?

            Sentinel.track(
              "auth.login",
              outcome: "failure",
              request: request,
              metadata: {
                "scope" => opts[:scope]&.to_s,
                "login" => Collectors::Warden.attempted_login(request, opts[:scope]),
                "reason" => opts[:message]&.to_s
              }.compact
            )
          end
        end

        ::Warden::Manager.before_logout do |user, auth, opts|
          Collectors::Warden.safely do
            Sentinel.track("auth.logout", outcome: "success", actor: user, request: ActionDispatch::Request.new(auth.env),
                           metadata: { "scope" => opts[:scope]&.to_s }.compact)
          end
        end

        @installed = true
      end

      def safely
        yield
      rescue StandardError => e
        Sentinel.logger.error("[Sentinel] warden hook failed: #{e.class}: #{e.message}")
        nil
      end

      # Strategy instances don't know the label they were registered under
      # (Warden::Strategies.add(:label, ...)), so look it up in the registry.
      def strategy_label(strategy)
        return nil unless strategy

        (::Warden::Strategies._strategies.key(strategy.class) || strategy.class.name).to_s
      rescue StandardError
        nil
      end

      def attempted_login(request, scope)
        params = request.params
        scoped = scope ? params[scope.to_s] : nil
        source = scoped.is_a?(Hash) ? scoped : params
        LOGIN_KEYS.each do |key|
          value = source[key]
          return value.to_s.downcase.first(255) if value.present?
        end
        nil
      rescue StandardError
        nil
      end
    end
  end
end
