require "rails/generators"

module Sentinel
  module Generators
    class InstallGenerator < Rails::Generators::Base
      source_root File.expand_path("templates", __dir__)

      desc "Installs Sentinel: copies initializer, installs migrations, and mounts the engine."

      def copy_initializer
        template "initializer.rb", "config/initializers/sentinel.rb"
      end

      def install_migrations
        rails_command "sentinel:install:migrations"
      end

      def mount_engine
        route 'mount Sentinel::Engine => "/sentinel"'
      end
    end
  end
end
