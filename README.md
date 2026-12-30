# Sentinel

A mountable Rails engine that acts as a lightweight SIEM for your Rails application, with a built-in web UI for configuring detection rules, triaging alerts, and browsing events — independent of where your logs are stored.

## Features

- **Storage-independent events**: Ships with an ActiveRecord event store (`:active_record`) and a no-op store (`:none`), or plug in your own `Sentinel::EventStore::Base` adapter (OpenSearch, Loki, S3, etc.).
- **Automatic collectors**:
  - Rack middleware for `http.request` events (status, IP, path, duration, exceptions)
  - `Rails.error` subscriber for handled and unhandled `app.error` events
  - Warden / Devise hooks for `auth.login` and `auth.logout`
  - `Rack::Attack` subscriber for throttle and blocklist hits
  - `Sentinel::Audited` model concern for `model.created` / `updated` / `destroyed`
  - `Sentinel.track("export.csv", actor: current_user, metadata: { rows: 50_000 })` for custom events
- **GUI rule management**:
  - Visual nested condition builder (`all` / `any` / `none`) + raw JSON mode
  - 18 operators (`eq`, `in`, `contains`, `matches`, `gt`/`gte`/`lt`/`lte`, `cidr`, `exists`, ...)
  - Sliding-window thresholds grouped by any field (stored in `Rails.cache`)
  - Built-in rule templates, dry-run mode, version history, and a test panel (replay recent events or test a sample JSON payload)
- **Alert triage UI**:
  - Open / acknowledge / resolve / false-positive workflow, assignees, notes, and triggering/related event views
  - Optional response hooks (`block_ip_handler`, `lock_actor_handler`)
  - Automatic [Parry](https://github.com/gregmolnar/parry) integration: when `parry` is loaded, displays blocked-host indicators and a **Block host** button that permanently blocklists the IP (`"blocked by sentinel"`)
  - Pluggable notifiers: Log, Webhook, Slack, Email, or any callable
- **IP intelligence & reputation**:
  - Pluggable providers: built-in zero-key RDAP + reverse DNS (`:rdap`), offline classifier + CIDR allowlist/blocklist (`:local`), AbuseIPDB, IPinfo, composite chains, or any custom callable
  - Cached IP info panels on alerts and events, plus a dedicated `/sentinel/ips/:ip` report with Sentinel history
  - Optional automatic event enrichment (`enrich_events_with_ip_intel`) so rules can match on country, ASN, tags, or abuse score

## Installation

Add to your `Gemfile`:

```ruby
gem "sentinel-siem"
```

Run the install generator and migrate:

```bash
bin/rails generate sentinel:install
bin/rails db:migrate
```

Configure authentication in `config/initializers/sentinel.rb` (required outside development/test):

```ruby
Sentinel.configure do |config|
  config.authenticate = -> { current_user&.admin? }
end
```

Visit `/sentinel` in your browser.

## Pruning old records

Sentinel doesn't delete old records on its own, so schedule `Sentinel::PruneJob` to run regularly (daily is a good default). With Solid Queue, add it to `config/recurring.yml`:

```yaml
production:
  sentinel_prune:
    class: Sentinel::PruneJob
    schedule: every day at 3am
```

Or run the equivalent rake task from cron:

```bash
bin/rails sentinel:prune
```

Configure how long records are kept in `config/initializers/sentinel.rb`:

```ruby
Sentinel.configure do |config|
  config.retention = 14.days       # raw events (default: 14 days, nil keeps them forever)
  config.alert_retention = 90.days # resolved and false-positive alerts (default: nil, keeps them forever)
end
```

Open and acknowledged alerts are never pruned. Custom event stores need to implement `#prune(before:)` for their events to be deleted.

## Development

```bash
bin/rails test
```
