require_relative "lib/sentinel/version"

Gem::Specification.new do |spec|
  spec.name        = "sentinel-siem"
  spec.version     = Sentinel::VERSION
  spec.authors     = [ "Greg Molnar" ]
  spec.email       = [ "molnargerg@gmail.com" ]
  spec.homepage    = "https://github.com/gregmolnar/sentinel"
  spec.summary     = "A mountable Rails SIEM engine with GUI rule management and alert triage."
  spec.description = "Sentinel is a mountable Rails engine that captures security events from your application, evaluates data-driven detection rules with sliding-window thresholds, and provides a web UI for managing rules, alerts, and events independently of your log storage."
  spec.license     = "MIT"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = spec.homepage

  spec.required_ruby_version = ">= 3.2"

  spec.files = Dir.chdir(File.expand_path(__dir__)) do
    Dir["{app,config,db,lib}/**/*", "MIT-LICENSE", "Rakefile", "README.md"]
  end

  spec.add_dependency "rails", ">= 7.1"
end
