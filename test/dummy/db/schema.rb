# This file is auto-generated from the current state of the database. Instead
# of editing this file, please use the migrations feature of Active Record to
# incrementally modify your database, and then regenerate this schema definition.
#
# This file is the source Rails uses to define your schema when running `bin/rails
# db:schema:load`. When creating a new database, `bin/rails db:schema:load` tends to
# be faster and is potentially less error prone than running all of your
# migrations from scratch. Old migrations may fail to apply correctly if those
# migrations use external dependencies or application code.
#
# It's strongly recommended that you check this file into your version control system.

ActiveRecord::Schema[8.1].define(version: 2026_12_30_000002) do
  create_table "sentinel_alert_notes", force: :cascade do |t|
    t.integer "alert_id", null: false
    t.string "author"
    t.text "body", null: false
    t.string "kind", default: "comment", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["alert_id"], name: "index_sentinel_alert_notes_on_alert_id"
  end

  create_table "sentinel_alerts", force: :cascade do |t|
    t.integer "rule_id"
    t.string "rule_name"
    t.string "title", null: false
    t.string "severity", null: false
    t.string "status", default: "open", null: false
    t.string "fingerprint", null: false
    t.string "group_value"
    t.integer "event_count", default: 1, null: false
    t.datetime "first_seen_at", null: false
    t.datetime "last_seen_at", null: false
    t.datetime "notified_at"
    t.boolean "dry_run", default: false, null: false
    t.json "sample_events"
    t.string "assignee"
    t.datetime "resolved_at"
    t.string "resolved_by"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["last_seen_at"], name: "index_sentinel_alerts_on_last_seen_at"
    t.index ["rule_id", "fingerprint", "dry_run"], name: "index_sentinel_alerts_unique_active", unique: true, where: "status IN ('open', 'acknowledged')"
    t.index ["rule_id", "fingerprint", "status"], name: "index_sentinel_alerts_on_rule_id_and_fingerprint_and_status"
    t.index ["rule_id"], name: "index_sentinel_alerts_on_rule_id"
    t.index ["status", "severity"], name: "index_sentinel_alerts_on_status_and_severity"
  end

  create_table "sentinel_events", force: :cascade do |t|
    t.string "name", null: false
    t.datetime "occurred_at", null: false
    t.string "ip"
    t.string "actor_type"
    t.string "actor_id"
    t.string "actor_label"
    t.string "outcome"
    t.string "request_id"
    t.string "http_method"
    t.string "path", limit: 2048
    t.integer "status"
    t.string "user_agent", limit: 512
    t.json "metadata"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["actor_id", "occurred_at"], name: "index_sentinel_events_on_actor_id_and_occurred_at"
    t.index ["ip", "occurred_at"], name: "index_sentinel_events_on_ip_and_occurred_at"
    t.index ["name", "occurred_at"], name: "index_sentinel_events_on_name_and_occurred_at"
    t.index ["occurred_at", "name", "outcome", "ip"], name: "index_sentinel_events_on_stats"
    t.index ["occurred_at"], name: "index_sentinel_events_on_occurred_at"
  end

  create_table "sentinel_rule_versions", force: :cascade do |t|
    t.integer "rule_id", null: false
    t.integer "version", null: false
    t.json "snapshot"
    t.json "changeset"
    t.string "author"
    t.datetime "created_at", null: false
    t.index ["rule_id"], name: "index_sentinel_rule_versions_on_rule_id"
  end

  create_table "sentinel_rules", force: :cascade do |t|
    t.string "name", null: false
    t.text "description"
    t.boolean "enabled", default: true, null: false
    t.boolean "dry_run", default: false, null: false
    t.boolean "notify", default: true, null: false
    t.string "severity", default: "medium", null: false
    t.string "event_name"
    t.json "conditions"
    t.integer "threshold", default: 1, null: false
    t.integer "window_seconds", default: 300, null: false
    t.string "group_by"
    t.integer "suppress_seconds", default: 3600, null: false
    t.integer "version", default: 1, null: false
    t.string "template_key"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["enabled"], name: "index_sentinel_rules_on_enabled"
  end

  add_foreign_key "sentinel_alert_notes", "sentinel_alerts", column: "alert_id", on_delete: :cascade
  add_foreign_key "sentinel_alerts", "sentinel_rules", column: "rule_id", on_delete: :nullify
  add_foreign_key "sentinel_rule_versions", "sentinel_rules", column: "rule_id", on_delete: :cascade
end
