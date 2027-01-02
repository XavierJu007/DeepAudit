package com.acme.audit.mapper;

import com.acme.audit.model.ReportPreference;
import java.util.List;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

@Mapper
public interface AuditReportMapper {
    void insertPreference(ReportPreference pref);

    String findLatestSortClause(@Param("ownerDept") String ownerDept);

    List<ReportPreference> listPreferencesOrdered(@Param("sortClause") String sortClause);

    @Select("SELECT id, owner_dept, sort_clause FROM report_preferences ORDER BY ${sortClause}")
    List<ReportPreference> queryByStoredOrder(@Param("sortClause") String sortClause);
}
