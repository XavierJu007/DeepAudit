class AuditLog < ApplicationRecord
  def self.search_by_department(department)
    AuditLog.find_by_sql(
      "SELECT id, action, created_at FROM audit_logs WHERE department = '#{department}'"
    )
  end
end
