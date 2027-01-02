package com.acme.audit.service;

import com.acme.audit.mapper.AuditReportMapper;
import com.acme.audit.model.ReportPreference;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class ReportExportService {
    private final AuditReportMapper auditReportMapper;

    @Autowired
    public ReportExportService(AuditReportMapper auditReportMapper) {
        this.auditReportMapper = auditReportMapper;
    }

    public List<ReportPreference> exportForDepartment(String ownerDept) {
        String storedSort = auditReportMapper.findLatestSortClause(ownerDept);
        if (storedSort == null || storedSort.isBlank()) {
            storedSort = "id DESC";
        }
        List<ReportPreference> rows = auditReportMapper.listPreferencesOrdered(storedSort);
        if (rows.isEmpty()) {
            return auditReportMapper.queryByStoredOrder(storedSort);
        }
        return rows;
    }
}
