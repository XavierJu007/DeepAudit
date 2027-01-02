package repo

import (
	"context"
	"database/sql"
	"errors"
)

type ReportSummary struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Category  string `json:"category"`
	CreatedAt string `json:"created_at"`
}

type ReportRepo struct {
	db *sql.DB
}

func NewReportRepo(db *sql.DB) *ReportRepo {
	return &ReportRepo{db: db}
}

func (r *ReportRepo) FindByTenantAndCategory(
	ctx context.Context,
	tenantID string,
	category string,
	limit int,
) ([]ReportSummary, error) {
	if r.db == nil {
		return nil, errors.New("database handle not configured")
	}

	const query = "SELECT id, title, category, created_at FROM reports WHERE tenant_id = $1 AND category = $2 ORDER BY id DESC LIMIT $3"
	rows, err := r.db.QueryContext(ctx, query, tenantID, category, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []ReportSummary
	for rows.Next() {
		var item ReportSummary
		if err := rows.Scan(&item.ID, &item.Title, &item.Category, &item.CreatedAt); err != nil {
			return nil, err
		}
		results = append(results, item)
	}
	return results, rows.Err()
}
