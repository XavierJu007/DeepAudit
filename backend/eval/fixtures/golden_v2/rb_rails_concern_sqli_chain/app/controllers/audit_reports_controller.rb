class AuditReportsController < ApplicationController
  include ReportFilterable

  def search
    result = load_department_reports(params[:department], params[:status])
    render json: result
  end
end
