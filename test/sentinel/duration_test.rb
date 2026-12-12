require "test_helper"

class SentinelDurationTest < ActiveSupport::TestCase
  test "parses numeric and unit strings" do
    assert_equal 30, Sentinel::Duration.parse("30s")
    assert_equal 300, Sentinel::Duration.parse("5m")
    assert_equal 7200, Sentinel::Duration.parse("2h")
    assert_equal 86_400, Sentinel::Duration.parse("1d")
    assert_equal 604_800, Sentinel::Duration.parse("1w")
    assert_equal 5400, Sentinel::Duration.parse("1h 30m")
    assert_equal 45, Sentinel::Duration.parse("45")
    assert_equal 120, Sentinel::Duration.parse(120)
    assert_nil Sentinel::Duration.parse("")
    assert_nil Sentinel::Duration.parse(nil)
  end

  test "raises on invalid durations" do
    assert_raises(ArgumentError) { Sentinel::Duration.parse("5x") }
    assert_raises(ArgumentError) { Sentinel::Duration.parse("abc") }
    assert_raises(ArgumentError) { Sentinel::Duration.parse("5m junk") }
  end

  test "formats seconds into readable units" do
    assert_equal "0s", Sentinel::Duration.format(0)
    assert_equal "45s", Sentinel::Duration.format(45)
    assert_equal "5m", Sentinel::Duration.format(300)
    assert_equal "2h", Sentinel::Duration.format(7200)
    assert_equal "1d", Sentinel::Duration.format(86_400)
    assert_equal "1w", Sentinel::Duration.format(604_800)
    assert_equal "90s", Sentinel::Duration.format(90)
  end
end
