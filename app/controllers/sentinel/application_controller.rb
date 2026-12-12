module Sentinel
  class ApplicationController < Sentinel.config.base_controller_class.constantize
    protect_from_forgery with: :exception

    layout "sentinel/application"
    helper Sentinel::ApplicationHelper

    before_action :sentinel_authenticate!
    before_action :sentinel_set_current_user

    private

    def sentinel_authenticate!
      config = Sentinel.config

      if config.http_basic_auth_user.present?
        authenticate_or_request_with_http_basic("Sentinel") do |user, password|
          ActiveSupport::SecurityUtils.secure_compare(user, config.http_basic_auth_user.to_s) &
            ActiveSupport::SecurityUtils.secure_compare(password, config.http_basic_auth_password.to_s)
        end
      elsif config.authenticate
        # Deny unless the block returns a truthy value (or renders/redirects itself),
        # so a nil from e.g. `current_user&.admin?` for a signed-out visitor is refused.
        allowed = instance_exec(&config.authenticate)
        head :forbidden unless allowed || performed?
      elsif !Rails.env.local?
        render plain: "Sentinel is locked. Configure Sentinel.config.authenticate or http_basic_auth_user.",
               status: :forbidden
      end
    end

    def sentinel_set_current_user
      Sentinel::Current.user_label = Sentinel.config.current_user_label&.call(self)
    end

    def sentinel_user
      Sentinel::Current.user_label
    end
    helper_method :sentinel_user
  end
end
