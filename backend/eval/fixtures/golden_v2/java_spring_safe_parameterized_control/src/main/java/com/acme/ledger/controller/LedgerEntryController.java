package com.acme.ledger.controller;

import com.acme.ledger.model.LedgerEntry;
import com.acme.ledger.service.LedgerQueryService;
import jakarta.validation.Valid;
import java.security.Principal;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/ledger")
public class LedgerEntryController {
    private final LedgerQueryService ledgerQueryService;

    public LedgerEntryController(LedgerQueryService ledgerQueryService) {
        this.ledgerQueryService = ledgerQueryService;
    }

    @PreAuthorize("hasRole('ANALYST')")
    @GetMapping("/entries")
    public List<LedgerEntry> listEntries(
            @RequestParam("accountCode") String accountCode,
            @RequestParam(value = "sortKey", defaultValue = "created") String sortKey,
            Principal principal) {
        return ledgerQueryService.findAuthorizedEntries(principal.getName(), accountCode, sortKey);
    }

    @PreAuthorize("hasRole('ANALYST')")
    @PostMapping("/entries")
    public String createEntry(@Valid @RequestBody LedgerEntry entry, Principal principal) {
        ledgerQueryService.recordEntry(principal.getName(), entry);
        return "created";
    }
}
