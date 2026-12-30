module Sentinel
  module EventStore
    # Default store: the sentinel_events table in the host application's database.
    class ActiveRecord < Base
      COLUMNS = %w[name occurred_at ip actor_type actor_id actor_label outcome request_id http_method path status user_agent metadata].freeze
      SCAN_MULTIPLIER = 10

      def write(events)
        rows = Array(events).map { |event| row_for(event) }
        return true if rows.empty?

        Sentinel::EventRecord.insert_all(rows)
        true
      end

      def searchable?
        true
      end

      def search(name: nil, ip: nil, actor: nil, path: nil, outcome: nil, field: nil, value: nil,
                 since: nil, until_time: nil, before_id: nil, limit: 100)
        scope = Sentinel::EventRecord.order(id: :desc)
        scope = apply_name(scope, name) if name.present?
        scope = scope.where(ip: ip) if ip.present?
        scope = scope.where(outcome: outcome) if outcome.present?
        scope = scope.where("actor_label = :a OR actor_id = :a", a: actor.to_s) if actor.present?
        scope = scope.where("path LIKE ?", "%#{Sentinel::EventRecord.sanitize_sql_like(path)}%") if path.present?
        scope = scope.where(occurred_at: since..) if since
        scope = scope.where(occurred_at: ..until_time) if until_time
        scope = scope.where(id: ...before_id.to_i) if before_id.present?

        if field.present?
          column = field.to_s
          if (COLUMNS - %w[metadata]).include?(column)
            scope.where(column => value).limit(limit).map(&:to_event)
          else
            scope.limit(limit * SCAN_MULTIPLIER).map(&:to_event)
              .select { |event| event.fetch(field).to_s == value.to_s }.first(limit)
          end
        else
          scope.limit(limit).map(&:to_event)
        end
      end

      def find(id)
        Sentinel::EventRecord.find_by(id: id)&.to_event
      end

      def prune(before:)
        Sentinel::EventRecord.where(occurred_at: ...before).in_batches(of: 5_000).delete_all
      end

      def stats(since:)
        scope = Sentinel::EventRecord.where(occurred_at: since..)
        # One pass gives the total, failures and event types; names and outcomes are low-cardinality.
        counts = scope.group(:name, :outcome).count
        by_name = counts.each_with_object(Hash.new(0)) { |((name, _), count), sums| sums[name] += count }
        {
          total: counts.values.sum,
          by_name: by_name.sort_by { |name, count| [ -count, name ] }.first(8).to_h,
          top_ips: scope.where.not(ip: nil).group(:ip).order(Arel.sql("COUNT(*) DESC")).limit(8).count,
          failures: counts.sum { |(_, outcome), count| outcome == "failure" ? count : 0 }
        }
      end

      private

      def apply_name(scope, name)
        if name.include?("*")
          scope.where("name LIKE ?", Sentinel::EventRecord.sanitize_sql_like(name).tr("*", "%"))
        else
          scope.where(name: name)
        end
      end

      def row_for(event)
        h = event.to_h
        row = COLUMNS.index_with { |c| h[c] }
        row["occurred_at"] = event.occurred_at
        row["metadata"] = event.metadata
        row["path"] = row["path"]&.first(2048)
        row
      end
    end
  end
end
