// site_urls.go —— 站内爬虫 URL 存储（v6.18.0 批次C）。
// URL 粒度独立表，不进 assets（避免污染 uk_assets 业务键序）；
// UNIQUE(project_id, url) 幂等 upsert；随 dataretention 归档清理。

package store

import (
	"strings"
	"time"
)

// SiteURLIn 爬虫产出的 URL 行（与 collect.CrawlURL 解耦——store 不反向依赖 collect）。
type SiteURLIn struct {
	URL    string
	Title  string
	Status int
	Depth  int
}

// UpsertSiteURLs 批量写入/更新爬取 URL（同 project+url 存在则刷新 title/status/last_seen）。
func (s *Store) UpsertSiteURLs(projectID string, urls []SiteURLIn) error {
	if len(urls) == 0 {
		return nil
	}
	now := fmtTime(time.Now())
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO site_urls(project_id,host,url,title,status,source,first_seen,last_seen)
		VALUES(?,?,?,?,?,'crawl',?,?)
		ON CONFLICT(project_id,url) DO UPDATE SET
		  title=CASE WHEN excluded.title<>'' THEN excluded.title ELSE site_urls.title END,
		  status=CASE WHEN excluded.status<>0 THEN excluded.status ELSE site_urls.status END,
		  last_seen=excluded.last_seen`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, u := range urls {
		host := hostOfURL(u.URL)
		if _, err := stmt.Exec(projectID, host, u.URL, u.Title, u.Status, now, now); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// ListSiteURLs 项目爬取 URL 列表（新→旧）。
func (s *Store) ListSiteURLs(projectID, host string, limit, offset int) ([]map[string]any, int, error) {
	if limit <= 0 {
		limit = 200
	}
	where := " WHERE project_id=?"
	args := []any{projectID}
	if host != "" {
		where += " AND host=?"
		args = append(args, host)
	}
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM site_urls`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.Query(`SELECT url,title,status,host,first_seen,last_seen FROM site_urls`+where+
		` ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var url, title, hostV, fs, ls string
		var status int
		if err := rows.Scan(&url, &title, &status, &hostV, &fs, &ls); err != nil {
			return nil, 0, err
		}
		out = append(out, map[string]any{"url": url, "title": title, "status": status,
			"host": hostV, "first_seen": fs, "last_seen": ls})
	}
	return out, total, rows.Err()
}

// hostOfURL 从 URL 取 host（解析失败回退原串截断）。
func hostOfURL(u string) string {
	i := strings.Index(u, "://")
	if i >= 0 {
		u = u[i+3:]
	}
	if j := strings.IndexAny(u, "/?#"); j >= 0 {
		u = u[:j]
	}
	if len(u) > 200 {
		u = u[:200]
	}
	return u
}

