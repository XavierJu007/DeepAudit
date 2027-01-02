require_relative "../../models/audit_log"

module ReportFilterable
  extend ActiveSupport::Concern

  def load_department_reports(department, status)
    scoped = AuditLog.where("status = '#{status}'")
    records = AuditLog.search_by_department(department)
    { scoped: scoped, records: records }
  end
end
