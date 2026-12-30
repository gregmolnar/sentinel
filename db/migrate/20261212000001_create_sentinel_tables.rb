class CreateSentinelTables < ActiveRecord::Migration[7.1]
  def change
    create_table :sentinel_events, if_not_exists: true do |t|
      t.string :name, null: false
      t.datetime :occurred_at, null: false, precision: 6
      t.string :ip
      t.string :actor_type
      t.string :actor_id
      t.string :actor_label
      t.string :outcome
      t.string :request_id
      t.string :http_method
      t.string :path, limit: 2048
      t.integer :status
      t.string :user_agent, limit: 512
      t.json :metadata
      t.timestamps
    end
    add_index :sentinel_events, :occurred_at, if_not_exists: true
    add_index :sentinel_events, [ :name, :occurred_at ], if_not_exists: true
    add_index :sentinel_events, [ :ip, :occurred_at ], if_not_exists: true
    add_index :sentinel_events, [ :actor_id, :occurred_at ], if_not_exists: true

    create_table :sentinel_rules, if_not_exists: true do |t|
      t.string :name, null: false
      t.text :description
      t.boolean :enabled, null: false, default: true
      t.boolean :dry_run, null: false, default: false
      t.boolean :notify, null: false, default: true
      t.string :severity, null: false, default: "medium"
      t.string :event_name
      t.json :conditions
      t.integer :threshold, null: false, default: 1
      t.integer :window_seconds, null: false, default: 300
      t.string :group_by
      t.integer :suppress_seconds, null: false, default: 3600
      t.integer :version, null: false, default: 1
      t.string :template_key
      t.timestamps
    end
    add_index :sentinel_rules, :enabled, if_not_exists: true

    create_table :sentinel_rule_versions, if_not_exists: true do |t|
      t.references :rule, null: false, foreign_key: { to_table: :sentinel_rules, on_delete: :cascade }
      t.integer :version, null: false
      t.json :snapshot
      t.json :changeset
      t.string :author
      t.datetime :created_at, null: false
    end

    create_table :sentinel_alerts, if_not_exists: true do |t|
      t.references :rule, foreign_key: { to_table: :sentinel_rules, on_delete: :nullify }
      t.string :rule_name
      t.string :title, null: false
      t.string :severity, null: false
      t.string :status, null: false, default: "open"
      t.string :fingerprint, null: false
      t.string :group_value
      t.integer :event_count, null: false, default: 1
      t.datetime :first_seen_at, null: false
      t.datetime :last_seen_at, null: false
      t.datetime :notified_at
      t.boolean :dry_run, null: false, default: false
      t.json :sample_events
      t.string :assignee
      t.datetime :resolved_at
      t.string :resolved_by
      t.timestamps
    end
    add_index :sentinel_alerts, [ :status, :severity ], if_not_exists: true
    add_index :sentinel_alerts, [ :rule_id, :fingerprint, :status ], if_not_exists: true
    add_index :sentinel_alerts, :last_seen_at, if_not_exists: true

    create_table :sentinel_alert_notes, if_not_exists: true do |t|
      t.references :alert, null: false, foreign_key: { to_table: :sentinel_alerts, on_delete: :cascade }
      t.string :author
      t.text :body, null: false
      t.string :kind, null: false, default: "comment"
      t.timestamps
    end
  end
end
