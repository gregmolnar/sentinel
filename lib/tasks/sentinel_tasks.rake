namespace :sentinel do
  desc "Prune raw events past Sentinel.config.retention (and closed alerts if alert_retention is set)"
  task prune: :environment do
    Sentinel::PruneJob.perform_now
  end
end
