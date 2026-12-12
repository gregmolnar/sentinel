module Sentinel
  class EvaluateJob < ApplicationJob
    discard_on ActiveJob::DeserializationError

    def perform(events)
      Sentinel::Processor.call(events.map { |h| Sentinel::Event.from_h(h) })
    end
  end
end
