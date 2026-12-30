require "test_helper"

class Sentinel::MigrationsTest < ActiveSupport::TestCase
  # Host apps can end up with the tables but without the matching schema_migrations rows,
  # e.g. after the migrations were copied again under new timestamps.
  test "migrations can run again on a migrated database" do
    rule = Sentinel::Rule.create!(name: "Keep me")

    assert_no_changes -> { schema } do
      ActiveRecord::Migration.suppress_messages do
        ActiveRecord::MigrationContext.new(Sentinel::Engine.root.join("db/migrate").to_s).migrations.each do |migration|
          migration.migrate(:up)
        end
      end
    end

    assert Sentinel::Rule.exists?(rule.id)
  end

  private

  def schema
    connection = Sentinel::ApplicationRecord.connection
    connection.tables.grep(/\Asentinel_/).sort.to_h do |table|
      [ table, [ connection.columns(table).map(&:name), connection.indexes(table).map(&:name).sort ] ]
    end
  end
end
