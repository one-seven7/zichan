package export

// events.go — 事件流导出（v6.12.0）：JSON（给工具消费）/ Excel（人工分析）。

import (
	"encoding/json"
	"time"

	"github.com/xuri/excelize/v2"

	"zichan/internal/model"
)

// EventsExcel 事件列表导出为单 sheet 工作簿。
func EventsExcel(events []*model.AssetEvent, projNames map[string]string) (*excelize.File, error) {
	f := excelize.NewFile()
	const sheet = "事件"
	f.SetSheetName("Sheet1", sheet)
	head := []string{"时间", "项目", "类型", "域名", "IP", "端口", "详情"}
	sw, err := f.NewStreamWriter(sheet)
	if err != nil {
		return nil, err
	}
	// v6.16.0 fix: headers must go through the StreamWriter - cells written via
	// SetCellStr BEFORE NewStreamWriter are silently dropped when Flush replaces
	// the worksheet XML (exported events xlsx had no header row at all).
	hc := make([]any, len(head))
	for i, h := range head {
		hc[i] = any(h)
	}
	_ = sw.SetRow("A1", hc)
	redStyle, _ := f.NewStyle(&excelize.Style{Font: &excelize.Font{Color: "F85149"}})
	for i, e := range events {
		rowNum := i + 2
		cells := []any{
			e.CreatedAt.Format("2006-01-02 15:04:05"),
			projNames[e.ProjectID],
			e.Type,
			e.Host, e.IP, e.Port, e.Detail,
		}
		opts := excelize.RowOpts{}
		if e.Type == "removed" || e.Type == "changed" || e.Type == "exposure" ||
			e.Type == "tls_expiry" || e.Type == "domain_expiry" || e.Type == "content_changed" {
			opts.StyleID = redStyle
		}
		ac, _ := excelize.CoordinatesToCellName(1, rowNum)
		_ = sw.SetRow(ac, cells, opts)
	}
	_ = sw.Flush()
	return f, nil
}

// EventsJSON 事件列表 JSON 导出。
func EventsJSON(events []*model.AssetEvent, projNames map[string]string) ([]byte, error) {
	type evRow struct {
		Time     string `json:"time"`
		Project  string `json:"project"`
		Type     string `json:"type"`
		Host     string `json:"host"`
		IP       string `json:"ip"`
		Port     int    `json:"port"`
		Detail   string `json:"detail"`
	}
	rows := make([]evRow, 0, len(events))
	for _, e := range events {
		rows = append(rows, evRow{
			Time:    e.CreatedAt.Format("2006-01-02 15:04:05"),
			Project: projNames[e.ProjectID],
			Type:    e.Type,
			Host:    e.Host, IP: e.IP, Port: e.Port, Detail: e.Detail,
		})
	}
	payload := map[string]any{"total": len(rows), "exported_at": time.Now().Format(time.RFC3339), "events": rows}
	return marshalJSON(payload)
}

// marshalJSON JSON 序列化。
func marshalJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}
