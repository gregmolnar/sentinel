module Sentinel
  # Opens a new alert or folds the event into the matching open alert.
  #
  # While an alert is open (or acknowledged), repeated triggers for the same
  # rule and group are added to it instead of creating new alerts.
  # Notifications are re-sent at most once per the rule's suppression window.
  module AlertRecorder
    SAMPLE_LIMIT = 20
    LOCK_TTL = 5
    LOCK_RETRIES = 20
    LOCK_SLEEP = 0.02

    @process_mutex = Mutex.new
    @fingerprint_mutexes = {}

    module_function

    def record(rule, group_value, event, estimate)
      fingerprint = fingerprint_for(rule, group_value)
      now = Time.current

      with_fingerprint_lock(rule.id, fingerprint, rule.dry_run) do
        upsert_alert(rule, group_value, fingerprint, event, estimate, now)
      end
    end

    def upsert_alert(rule, group_value, fingerprint, event, estimate, now, retries: 3)
      alert = find_active_alert(rule, fingerprint)
      if alert
        fold_into(alert, rule, event, now)
      else
        create_alert(rule, group_value, fingerprint, event, estimate)
      end
    rescue ActiveRecord::RecordNotUnique
      raise if retries <= 0

      alert = find_active_alert(rule, fingerprint)
      return fold_into(alert, rule, event, now) if alert

      upsert_alert(rule, group_value, fingerprint, event, estimate, now, retries: retries - 1)
    end

    def find_active_alert(rule, fingerprint)
      Sentinel::Alert.active
        .where(rule_id: rule.id, fingerprint: fingerprint, dry_run: rule.dry_run)
        .order(:id)
        .first
    end

    def fold_into(alert, rule, event, now)
      alert.with_lock do
        alert.event_count += 1
        alert.last_seen_at = [ alert.last_seen_at, event.occurred_at ].compact.max
        alert.sample_events = (Array(alert.sample_events) + [ event.to_h ]).last(SAMPLE_LIMIT)
        alert.save!
      end
      notify(alert, rule) if renotify?(alert, rule, now)
      alert
    end

    def create_alert(rule, group_value, fingerprint, event, estimate)
      alert = Sentinel::Alert.create!(
        rule_id: rule.id,
        rule_name: rule.name,
        title: title_for(rule, group_value),
        severity: rule.severity,
        status: "open",
        fingerprint: fingerprint,
        group_value: group_value,
        event_count: [ estimate.ceil, 1 ].max,
        first_seen_at: event.occurred_at,
        last_seen_at: event.occurred_at,
        dry_run: rule.dry_run,
        sample_events: [ event.to_h ]
      )
      notify(alert, rule)
      alert
    end

    def with_fingerprint_lock(rule_id, fingerprint, dry_run)
      key = "#{rule_id}:#{fingerprint}:#{dry_run}"
      mutex = @process_mutex.synchronize { @fingerprint_mutexes[key] ||= Mutex.new }
      mutex.synchronize do
        with_cache_lock("sentinel:alert_lock:#{key}") { yield }
      end
    ensure
      @process_mutex.synchronize do
        @fingerprint_mutexes.delete(key) if @fingerprint_mutexes.size > 1000
      end
    end

    def with_cache_lock(lock_key)
      store = Sentinel.counter_store
      return yield unless store

      acquired = false
      LOCK_RETRIES.times do
        if store.write(lock_key, true, unless_exist: true, expires_in: LOCK_TTL)
          acquired = true
          break
        end
        sleep(LOCK_SLEEP)
      end

      yield
    ensure
      store&.delete(lock_key) if acquired
    end

    def fingerprint_for(rule, group_value)
      Digest::SHA256.hexdigest("#{rule.id}:#{group_value}")
    end

    def title_for(rule, group_value)
      return rule.name if rule.group_by.blank? || group_value.blank?

      "#{rule.name} (#{rule.group_by}: #{group_value})"
    end

    def renotify?(alert, rule, now)
      # suppress_seconds == 0 means "notify once per alert".
      return false if alert.notified_at.nil? || rule.suppress_seconds.to_i <= 0

      alert.notified_at < now - rule.suppress_seconds.to_i
    end

    def notify(alert, rule)
      return if alert.dry_run || !rule.notify || Sentinel.config.notifiers.blank?

      alert.update_column(:notified_at, Time.current)
      if Sentinel.config.async
        Sentinel::NotifyJob.set(queue: Sentinel.config.queue_name).perform_later(alert.id)
      else
        Sentinel::NotifyJob.perform_now(alert.id)
      end
    end
  end
end
