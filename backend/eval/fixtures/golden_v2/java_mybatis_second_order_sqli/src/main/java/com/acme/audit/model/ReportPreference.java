package com.acme.audit.model;

public class ReportPreference {
    private Long id;
    private String ownerDept;
    private String sortClause;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getOwnerDept() {
        return ownerDept;
    }

    public void setOwnerDept(String ownerDept) {
        this.ownerDept = ownerDept;
    }

    public String getSortClause() {
        return sortClause;
    }

    public void setSortClause(String sortClause) {
        this.sortClause = sortClause;
    }
}
