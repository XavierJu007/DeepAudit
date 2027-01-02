package com.acme.audit.controller;

import com.acme.audit.model.ReportPreference;
import com.acme.audit.service.PreferenceService;
import com.acme.audit.service.ReportExportService;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/preferences")
public class PreferenceController {
    private final PreferenceService preferenceService;
    private final ReportExportService reportExportService;

    public PreferenceController(
            PreferenceService preferenceService,
            ReportExportService reportExportService) {
        this.preferenceService = preferenceService;
        this.reportExportService = reportExportService;
    }

    @PostMapping("/save")
    public String savePreference(
            @RequestParam("ownerDept") String ownerDept,
            @RequestParam("sortClause") String sortClause) {
        preferenceService.recordPreference(ownerDept, sortClause);
        return "saved";
    }

    @GetMapping("/export")
    public List<ReportPreference> exportSorted(@RequestParam("ownerDept") String ownerDept) {
        return reportExportService.exportForDepartment(ownerDept);
    }
}
