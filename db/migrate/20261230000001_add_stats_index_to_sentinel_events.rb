# Covers the dashboard's 24h aggregates, so they can be answered from the index alone.
class AddStatsIndexToSentinelEvents < ActiveRecord::Migration[7.1]
  disable_ddl_transaction!

  INDEX_NAME = "index_sentinel_events_on_stats"

  def up
    remove_invalid_index
    add_index :sentinel_events, [ :occurred_at, :name, :outcome, :ip ], if_not_exists: true, **index_options
  end

  def down
    remove_index :sentinel_events, if_exists: true, **index_options
  end

  private

  # An interrupted concurrent build leaves an invalid index behind. It is never used
  # for reads, but it would make if_not_exists skip the build.
  def remove_invalid_index
    index = connection.indexes(:sentinel_events).find { |i| i.name == INDEX_NAME }
    remove_index :sentinel_events, **index_options if index && !index.valid?
  end

  def index_options
    { name: INDEX_NAME, algorithm: (:concurrently if postgresql?) }.compact
  end

  def postgresql?
    connection.adapter_name.match?(/postg/i)
  end
end
