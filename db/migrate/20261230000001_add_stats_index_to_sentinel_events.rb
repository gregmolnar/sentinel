# Covers the dashboard's 24h aggregates, so they can be answered from the index alone.
class AddStatsIndexToSentinelEvents < ActiveRecord::Migration[7.1]
  disable_ddl_transaction!

  INDEX_NAME = "index_sentinel_events_on_stats"

  def up
    options = { name: INDEX_NAME }
    options[:algorithm] = :concurrently if postgresql?
    add_index :sentinel_events, [ :occurred_at, :name, :outcome, :ip ], **options
  end

  def down
    options = { name: INDEX_NAME }
    options[:algorithm] = :concurrently if postgresql?
    remove_index :sentinel_events, **options
  end

  private

  def postgresql?
    connection.adapter_name.match?(/postg/i)
  end
end
