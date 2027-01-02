package com.acme.audit.service;

import com.acme.audit.mapper.AuditReportMapper;
import com.acme.audit.model.ReportPreference;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class PreferenceService {
    private final AuditReportMapper auditReportMapper;

    @Autowired
    public PreferenceService(AuditReportMapper auditReportMapper) {
        this.auditReportMapper = auditReportMapper;
    }

    public void recordPreference(String ownerDept, String sortClause) {
        ReportPreference pref = new ReportPreference();
        pref.setOwnerDept(ownerDept);
        pref.setSortClause(sortClause);
        auditReportMapper.insertPreference(pref);
    }
}
