package com.acme.ledger.mapper;

import com.acme.ledger.model.LedgerEntry;
import java.util.List;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

@Mapper
public interface LedgerEntryMapper {
    void insertEntry(LedgerEntry entry);

    List<LedgerEntry> selectEntriesByOwner(
            @Param("ownerUsername") String ownerUsername,
            @Param("accountCode") String accountCode);

    @Select(
            "SELECT id, owner_username, account_code, memo FROM ledger_entries "
                    + "WHERE owner_username = #{ownerUsername} AND account_code = #{accountCode} "
                    + "ORDER BY account_code ASC")
    List<LedgerEntry> selectEntriesByOwnerSortedByAccount(
            @Param("ownerUsername") String ownerUsername,
            @Param("accountCode") String accountCode);
}
