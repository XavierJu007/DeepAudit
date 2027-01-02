require_relative "../services/record_payload_parser"

class RecordsController < ApplicationController
  def index
    @records = Record.where(account_id: current_user.id).order(created_at: :desc)
    render json: @records
  end

  def show
    @record = Record.where(id: params[:id], account_id: current_user.id).first!
    render json: @record
  end

  def create
    permitted = params.require(:record).permit(:title, :payload_json)
    parsed = RecordPayloadParser.parse_metadata(permitted[:payload_json])
    record = Record.create!(
      account_id: current_user.id,
      title: permitted[:title],
      metadata: parsed
    )
    render json: record, status: :created
  end
end
