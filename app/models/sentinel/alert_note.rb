module Sentinel
  class AlertNote < ApplicationRecord
    belongs_to :alert, class_name: "Sentinel::Alert"

    validates :body, presence: true, length: { maximum: 10_000 }
    validates :kind, inclusion: { in: %w[comment status] }
  end
end
