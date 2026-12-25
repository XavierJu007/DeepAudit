package models

type User struct {
	ID      uint   `json:"id"`
	Name    string `json:"name"`
	Role    string `json:"role"`
	IsAdmin bool   `json:"is_admin"`
	Status  string `json:"status"`
	Balance int64  `json:"balance"`
}

type Order struct {
	ID     uint   `json:"id"`
	UserID uint   `json:"user_id"`
	Status string `json:"status"`
	Total  int64  `json:"total"`
}
