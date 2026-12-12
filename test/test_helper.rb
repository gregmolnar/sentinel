# Configure Rails Environment
ENV["RAILS_ENV"] = "test"

require_relative "../test/dummy/config/environment"
ActiveRecord::Migrator.migrations_paths = [ File.expand_path("../test/dummy/db/migrate", __dir__) ]
ActiveRecord::Migrator.migrations_paths << File.expand_path("../db/migrate", __dir__)
require "rails/test_help"

if ActiveSupport::TestCase.respond_to?(:fixture_paths=)
  ActiveSupport::TestCase.fixture_paths = [ File.expand_path("fixtures", __dir__) ]
  ActionDispatch::IntegrationTest.fixture_paths = ActiveSupport::TestCase.fixture_paths
  ActiveSupport::TestCase.file_fixture_path = File.expand_path("fixtures", __dir__) + "/files"
  ActiveSupport::TestCase.fixtures :all
end

class ActiveSupport::TestCase
  setup do
    Sentinel.reset_config!
    Sentinel.config.async = false
    Sentinel.config.notifiers = []
    Sentinel.config.ip_intel_provider = :local
    Sentinel.config.counter_store = ActiveSupport::Cache::MemoryStore.new
    Sentinel::RuleSet.reset!
    Sentinel::Current.reset
  end

  teardown do
    Sentinel::Buffer.clear
    Sentinel::Current.reset
  end
end
