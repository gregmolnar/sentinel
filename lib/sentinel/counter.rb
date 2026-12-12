module Sentinel
  # Sliding window counters on top of any ActiveSupport::Cache store.
  #
  # Uses two fixed buckets and weights the previous one by how much of it
  # still overlaps the window (the classic "sliding window counter"), which
  # only needs atomic #increment and works the same on Memory, Redis,
  # Memcached and Solid Cache stores.
  module Counter
    module_function

    def hit(rule, group_value, at: Time.current)
      window = [ rule.window_seconds.to_i, 1 ].max
      t = at.to_f
      bucket = (t / window).floor
      elapsed = t - (bucket * window)
      base = key_base(rule, group_value)

      current = store.increment("#{base}:#{bucket}", 1, expires_in: (window * 2) + 60) || 1
      previous = store.read("#{base}:#{bucket - 1}", raw: true).to_i

      previous * ((window - elapsed) / window) + current.to_i
    end

    def key_base(rule, group_value)
      "sentinel:counter:#{rule.id}:#{rule.version}:#{Digest::SHA256.hexdigest(group_value.to_s)[0, 24]}"
    end

    def store
      Sentinel.counter_store
    end
  end
end
