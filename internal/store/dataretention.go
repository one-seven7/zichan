// dataretention.go —— 历史数据打包备份与清理（v6.17.2）。
// 将 N 天前（180/90/60/30）的 asset_events（按 created_at）与 scan_runs
// （按 started_at）归档为 zip（JSONL 流式写出，行内容 SELECT * 全列），
// zip 完整校验通过后才分块删除原行；归档失败绝不删数据。
// 行界用归档开始时的 max id 界定——归档期间新写入的行（id 更大）不会被删。

package store

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"zichan/internal/update"
)

// CountOldData 统计 N 天前的旧事件与旧扫描记录条数（预览用，无副作用）。
func (s *Store) CountOldData(days int) (int64, int64, error) {
	cutoff := fmtTime(time.Now().AddDate(0, 0, -days))
	var events, runs int64
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE created_at<?`, cutoff).Scan(&events); err != nil {
		return 0, 0, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM scan_runs WHERE started_at<?`, cutoff).Scan(&runs); err != nil {
		return 0, 0, err
	}
	return events, runs, nil
}

// archiveTable 流式归档单表旧行为 zip 条目（JSONL，一行一个 JSON 对象，全列）。
func (s *Store) archiveTable(zw *zip.Writer, entry, table, timeCol, cutoff string, maxID int64) (int64, error) {
	w, err := zw.Create(entry)
	if err != nil {
		return 0, err
	}
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	rows, err := s.db.Query(fmt.Sprintf(`SELECT * FROM %s WHERE %s<? AND id<=? ORDER BY id`, table, timeCol), cutoff, maxID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return 0, err
	}
	var n int64
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return n, err
		}
		obj := make(map[string]any, len(cols))
		for i, c := range cols {
			obj[c] = vals[i]
		}
		if err := enc.Encode(obj); err != nil {
			return n, err
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return n, err
	}
	return n, bw.Flush()
}

// ArchiveAndPrune 归档并清理 N 天前数据。zip 写出并校验通过后才删除；
// 返回归档文件路径与实际删除的事件/扫描记录条数。
func (s *Store) ArchiveAndPrune(days int, dir string) (string, int64, int64, error) {
	switch days {
	case 30, 60, 90, 180:
	default:
		return "", 0, 0, fmt.Errorf("归档范围仅支持 180/90/60/30 天")
	}
	cutoff := fmtTime(time.Now().AddDate(0, 0, -days))
	// 行界：满足条件的最大 id（归档期间新插入的行 id 更大，不会被删除）。
	var evMax, runMax int64
	if err := s.db.QueryRow(`SELECT IFNULL(MAX(id),0) FROM asset_events WHERE created_at<?`, cutoff).Scan(&evMax); err != nil {
		return "", 0, 0, err
	}
	if err := s.db.QueryRow(`SELECT IFNULL(MAX(id),0) FROM scan_runs WHERE started_at<?`, cutoff).Scan(&runMax); err != nil {
		return "", 0, 0, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", 0, 0, err
	}
	path := filepath.Join(dir, fmt.Sprintf("历史数据_%s_%d天前.zip", time.Now().Format("20060102_150405"), days))

	f, err := os.Create(path)
	if err != nil {
		return "", 0, 0, err
	}
	zw := zip.NewWriter(f)
	var runN int64
	tevN, err := s.archiveTable(zw, "events.jsonl", "asset_events", "created_at", cutoff, evMax)
	evN := tevN
	if err == nil {
		runN, err = s.archiveTable(zw, "runs.jsonl", "scan_runs", "started_at", cutoff, runMax)
	}
	// v6.18.0 批次C: 站内爬虫 URL 一并归档/清理（last_seen 为时间列）。
	var siteN int64
	var siteMax int64
	if err == nil {
		_ = s.db.QueryRow(`SELECT COALESCE(MAX(id),0) FROM site_urls WHERE last_seen<?`, cutoff).Scan(&siteMax)
		if siteMax > 0 {
			siteN, err = s.archiveTable(zw, "site_urls.jsonl", "site_urls", "last_seen", cutoff, siteMax)
		}
	}
	if err == nil {
		meta := fmt.Sprintf("cutoff=%s\ndays=%d\nevents=%d\nruns=%d\nsite_urls=%d\ngenerated=%s\nversion=%s\n",
			cutoff, days, evN, runN, siteN, time.Now().Format(time.RFC3339), update.Version)
		var mw io.Writer
		mw, err = zw.Create("meta.txt")
		if err == nil {
			_, err = mw.Write([]byte(meta))
		}
	}
	if err == nil {
		err = zw.Close()
	}
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		_ = os.Remove(path) // 归档失败：清掉半截文件，绝不删库
		return "", 0, 0, fmt.Errorf("归档写入失败: %w", err)
	}

	// 校验：zip 可打开、三个条目都在且非空（meta.txt 至少几字节）。
	if err := verifyArchive(path); err != nil {
		_ = os.Remove(path)
		return "", 0, 0, fmt.Errorf("归档校验失败: %w", err)
	}

	// 分块删除（每片 1000 行一个事务，缩小写锁持有时间）。
	delEvents, err := s.chunkedDeleteOld("asset_events", "created_at", cutoff, evMax)
	if err != nil {
		return path, 0, 0, fmt.Errorf("归档完成但删除事件失败（数据已安全归档）: %w", err)
	}
	delRuns, err := s.chunkedDeleteOld("scan_runs", "started_at", cutoff, runMax)
	if siteMax > 0 && err == nil {
		if _, err := s.chunkedDeleteOld("site_urls", "last_seen", cutoff, siteMax); err != nil {
			return path, delEvents, delRuns, fmt.Errorf("归档完成但删除站内 URL 失败（数据已安全归档）: %w", err)
		}
	}
	if err != nil {
		return path, delEvents, 0, fmt.Errorf("归档完成但删除扫描记录失败（数据已安全归档）: %w", err)
	}
	return path, delEvents, delRuns, nil
}

// verifyArchive 重开 zip 确认三个条目存在且非空。
func verifyArchive(path string) error {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer zr.Close()
	// v6.17.2 修正：条目允许为空——某张表恰好 0 行旧数据时，对应 JSONL 合法为空
	// （meta.txt 里记录了各表条数，可对照）。校验只确认三个条目都存在。
	want := map[string]bool{"events.jsonl": false, "runs.jsonl": false, "meta.txt": false, "site_urls.jsonl": false}
	for _, e := range zr.File {
		if _, ok := want[e.Name]; ok {
			want[e.Name] = true
		}
	}
	for name, seen := range want {
		if !seen {
			return fmt.Errorf("缺少条目 %s", name)
		}
	}
	return nil
}

// chunkedDeleteOld 分块删除行界内的旧行（每片 1000 行一个事务）。
func (s *Store) chunkedDeleteOld(table, timeCol, cutoff string, maxID int64) (int64, error) {
	var total int64
	for {
		res, err := s.db.Exec(fmt.Sprintf(
			`DELETE FROM %s WHERE id IN (SELECT id FROM %s WHERE %s<? AND id<=? LIMIT 1000)`,
			table, table, timeCol), cutoff, maxID)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
		if n < 1000 {
			return total, nil
		}
	}
}
