package com.acme.ledger.service;

import com.acme.ledger.mapper.LedgerEntryMapper;
import com.acme.ledger.model.LedgerEntry;
import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class LedgerQueryService {
    private static final Set<String> ALLOWED_SORT_KEYS = Set.of("created", "account");

    private final LedgerEntryMapper ledgerEntryMapper;

    @Autowired
    public LedgerQueryService(LedgerEntryMapper ledgerEntryMapper) {
        this.ledgerEntryMapper = ledgerEntryMapper;
    }

    public List<LedgerEntry> findAuthorizedEntries(
            String ownerUsername,
            String accountCode,
            String sortKey) {
        String normalizedSort = ALLOWED_SORT_KEYS.contains(sortKey) ? sortKey : "created";
        if ("account".equals(normalizedSort)) {
            return ledgerEntryMapper.selectEntriesByOwnerSortedByAccount(ownerUsername, accountCode);
        }
        return ledgerEntryMapper.selectEntriesByOwner(ownerUsername, accountCode);
    }

    public void recordEntry(String ownerUsername, LedgerEntry entry) {
        LedgerEntry sanitized = new LedgerEntry();
        sanitized.setOwnerUsername(ownerUsername);
        sanitized.setAccountCode(entry.getAccountCode());
        sanitized.setMemo(entry.getMemo());
        ledgerEntryMapper.insertEntry(sanitized);
    }
}
