package storage

import "errors"

type DocumentRecord struct {
	ID      string `json:"id"`
	OwnerID string `json:"owner_id"`
	Title   string `json:"title"`
}

type DocumentStore struct {
	records map[string]DocumentRecord
}

func NewDocumentStore() *DocumentStore {
	return &DocumentStore{
		records: map[string]DocumentRecord{
			"doc-100": {
				ID:      "doc-100",
				OwnerID: "analyst-1",
				Title:   "Quarterly Compliance Summary",
			},
		},
	}
}

func (s *DocumentStore) FindByOwner(ownerID, docID string) (DocumentRecord, error) {
	rec, ok := s.records[docID]
	if !ok || rec.OwnerID != ownerID {
		return DocumentRecord{}, errors.New("document not accessible")
	}
	return rec, nil
}
