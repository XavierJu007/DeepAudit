Rails.application.routes.draw do
  get "/reports/audit", to: "audit_reports#search"
end
