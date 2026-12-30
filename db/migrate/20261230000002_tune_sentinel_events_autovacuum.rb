# sentinel_events is insert-heavy and the dashboard reads its newest rows. By default
# PostgreSQL waits for inserts worth 20% of the table before vacuuming, and until then
# index-only scans have to visit the table for those rows. Vacuum every 50k inserts instead.
class TuneSentinelEventsAutovacuum < ActiveRecord::Migration[7.1]
  def up
    return unless supports_insert_autovacuum?

    execute <<~SQL
      ALTER TABLE #{quote_table_name("sentinel_events")} SET (
        autovacuum_vacuum_insert_scale_factor = 0,
        autovacuum_vacuum_insert_threshold = 50000
      )
    SQL
  end

  def down
    return unless supports_insert_autovacuum?

    execute <<~SQL
      ALTER TABLE #{quote_table_name("sentinel_events")} RESET (
        autovacuum_vacuum_insert_scale_factor,
        autovacuum_vacuum_insert_threshold
      )
    SQL
  end

  private

  # The insert-triggered autovacuum settings were added in PostgreSQL 13.
  def supports_insert_autovacuum?
    connection.adapter_name.match?(/postg/i) && connection.database_version >= 13_00_00
  end
end
