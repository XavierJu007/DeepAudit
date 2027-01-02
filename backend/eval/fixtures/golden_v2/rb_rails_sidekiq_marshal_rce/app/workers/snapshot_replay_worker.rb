require "base64"

class SnapshotReplayWorker
  include Sidekiq::Worker

  def perform(encoded_snapshot)
    raw_bytes = Base64.strict_decode64(encoded_snapshot.to_s)
    Marshal.load(raw_bytes)
  end
end
