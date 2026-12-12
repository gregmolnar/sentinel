class PagesController < ApplicationController
  def home
    render plain: "ok"
  end

  def forbidden
    render plain: "nope", status: :forbidden
  end

  def tracked
    Sentinel.track("export.csv", metadata: { rows: 1500 })
    render plain: "exported"
  end

  def boom
    raise RuntimeError, "something exploded"
  end
end
