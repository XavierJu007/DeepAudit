require_relative "../services/snapshot_import_service"

class ImportsController < ApplicationController
  def create
    permitted = params.require(:import).permit(:snapshot_blob)
    job_id = SnapshotImportService.enqueue_replay(permitted[:snapshot_blob])
    render json: { status: "queued", job_id: job_id }, status: :accepted
  end
end
