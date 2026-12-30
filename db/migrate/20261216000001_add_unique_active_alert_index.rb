class AddUniqueActiveAlertIndex < ActiveRecord::Migration[7.1]
  def up
    deduplicate_existing_active_alerts

    if connection.supports_partial_index?
      add_index :sentinel_alerts,
        [ :rule_id, :fingerprint, :dry_run ],
        unique: true,
        where: "status IN ('open', 'acknowledged')",
        name: "index_sentinel_alerts_unique_active",
        if_not_exists: true
    end
  end

  def down
    if index_exists?(:sentinel_alerts, [ :rule_id, :fingerprint, :dry_run ], name: "index_sentinel_alerts_unique_active")
      remove_index :sentinel_alerts, name: "index_sentinel_alerts_unique_active"
    end
  end

  private

  def deduplicate_existing_active_alerts
    return unless defined?(Sentinel::Alert)

    Sentinel::Alert.deduplicate_active!
  end
end
