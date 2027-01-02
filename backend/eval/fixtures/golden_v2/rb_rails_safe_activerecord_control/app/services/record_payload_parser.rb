require "json"

class RecordPayloadParser
  ALLOWED_KEYS = %w[source category region].freeze

  def self.parse_metadata(raw_json)
    return {} if raw_json.nil? || raw_json.empty?

    parsed = JSON.parse(raw_json)
    return {} unless parsed.is_a?(Hash)

    parsed.slice(*ALLOWED_KEYS)
  end
end
