module Sentinel
  class Engine < ::Rails::Engine
    isolate_namespace Sentinel

    initializer "sentinel.middleware" do |app|
      app.middleware.use Sentinel::Middleware
    end

    config.after_initialize do
      Sentinel::Collectors::Errors.install
      Sentinel::Collectors::Warden.install
      Sentinel::Collectors::RackAttack.install
    end

    config.to_prepare do
      Sentinel::RuleSet.reset!
    end
  end
end
