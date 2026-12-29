// candidate_roots.go —— 同主体其他主域候选（v6.18.0 主体发现）。
// 红线：候选绝不自动解析/探测/入扫描——确认后才由 web 层追加进 targets_raw。

package store

import "fmt"

// CandidateRoot 候选主域行。
type CandidateRoot struct {
	ID         int64  `json:"id"`
	ProjectID  string `json:"project_id"`
	Root       string `json:"root"`
	Source     string `json:"source"`     // txt / san / mx / brand
	Confidence string `json:"confidence"` // high / medium / low
	Status     string `json:"status"`     // pending / confirmed / rejected
	CreatedAt  string `json:"created_at"`
}

// AddCandidate 插入候选（UNIQUE(project_id, root) 幂等）。返回是否为新插入。
func (s *Store) AddCandidate(projectID, root, source, confidence string) (bool, error) {
	res, err := s.db.Exec(`INSERT OR IGNORE INTO candidate_roots(project_id,root,source,confidence,status,created_at)
		VALUES(?,?,?,?,'pending',datetime('now','localtime'))`,
		projectID, root, source, confidence)
	if err != nil {
		return false, fmt.Errorf("写入候选主域失败: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListCandidates 项目候选列表（新→旧）。
func (s *Store) ListCandidates(projectID string) ([]CandidateRoot, error) {
	rows, err := s.db.Query(`SELECT id,root,source,confidence,status,created_at
		FROM candidate_roots WHERE project_id=? ORDER BY id DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CandidateRoot{}
	for rows.Next() {
		var c CandidateRoot
		c.ProjectID = projectID
		if err := rows.Scan(&c.ID, &c.Root, &c.Source, &c.Confidence, &c.Status, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CandidateRootByID 取单条候选的 root（校验归属项目）。
func (s *Store) CandidateRootByID(projectID string, id int64) (string, string, error) {
	var root, status string
	err := s.db.QueryRow(`SELECT root,status FROM candidate_roots WHERE project_id=? AND id=?`,
		projectID, id).Scan(&root, &status)
	if err != nil {
		return "", "", err
	}
	return root, status, nil
}

// SetCandidateStatus 更新候选状态（pending/confirmed/rejected）。
func (s *Store) SetCandidateStatus(projectID string, id int64, status string) error {
	_, err := s.db.Exec(`UPDATE candidate_roots SET status=? WHERE project_id=? AND id=?`,
		status, projectID, id)
	return err
}
