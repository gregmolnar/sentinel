module Sentinel
  class Current < ActiveSupport::CurrentAttributes
    # Who is using the Sentinel UI, recorded on notes and rule versions.
    attribute :user_label
  end
end
