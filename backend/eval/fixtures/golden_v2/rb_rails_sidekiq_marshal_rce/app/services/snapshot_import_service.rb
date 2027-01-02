require_relative "../workers/snapshot_replay_worker"

class SnapshotImportService
  def self.enqueue_replay(encoded_snapshot)
    SnapshotReplayWorker.perform_async(encoded_snapshot)
  end
end
