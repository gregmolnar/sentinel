module Sentinel
  class RuleVersion < ApplicationRecord
    belongs_to :rule, class_name: "Sentinel::Rule"
  end
end
