package export

// json.go — 项目资产 JSON 导出（v6.9.0）：给 nuclei/爬虫/自研工具消费的
// 结构化导出（Excel 之外的第二种格式）。GET /api/projects/{id}/export?format=json

import (
	"encoding/json"
	"time"

	"zichan/internal/model"
	"zichan/internal/store"
)

// FromProjectJSON 项目全部资产（含已下线）序列化为 JSON。
func FromProjectJSON(st *store.Store, proj *model.Project) ([]byte, error) {
	assets, _, err := st.ListAssets(proj.ID, "", "", "", "", false, 1000000, 0)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"project": map[string]string{
			"name":    proj.Name,
			"targets": proj.TargetsRaw,
		},
		"exported_at": time.Now().Format(time.RFC3339),
		"total":       len(assets),
		"assets":      assets,
	}
	return json.Marshal(payload)
}

// JSONFileName JSON 导出文件名。
func JSONFileName(proj *model.Project) string {
	return FileName(proj, false) + ".json"
}
