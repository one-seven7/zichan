// snapshot.go —— 快照对比结果导出 Excel（v6.17.0）。
// 单 sheet「快照对比」：新增 / 下线 / 变更 三区块；区块标题行加粗，字段与 API 一致。

package export

import (
	"fmt"
	"strconv"

	"github.com/xuri/excelize/v2"

	"zichan/internal/store"
)

// SnapshotDiffFileName 快照对比导出文件名（复用既有消毒规则）。
func SnapshotDiffFileName(projectName, fromDate, toDate string) string {
	return fmt.Sprintf("快照对比_%s_%s_%s.xlsx", sanitizeFileName(projectName), fromDate, toDate)
}

// FromSnapshotDiff 快照对比结果导出为单 sheet 工作簿（新增/下线/变更三区块）。
func FromSnapshotDiff(projectName string, res *store.SnapshotDiffResult) (*excelize.File, error) {
	f := excelize.NewFile()
	const sheet = "快照对比"
	f.SetSheetName("Sheet1", sheet)

	bold, err := f.NewStyle(&excelize.Style{Font: &excelize.Font{Bold: true}})
	if err != nil {
		return nil, err
	}

	r := 1
	// 标题 + 摘要行
	f.SetCellStr(sheet, cell(1, r), "快照对比 - "+projectName)
	if err := f.SetCellStyle(sheet, cell(1, r), cell(7, r), bold); err != nil {
		return nil, err
	}
	r++
	f.SetCellStr(sheet, cell(1, r), fmt.Sprintf("旧时点 %s → 新时点 %s（新增 %d / 下线 %d / 变更 %d）",
		res.From.Label, res.To.Label, len(res.Added), len(res.Removed), len(res.Changed)))
	r++

	writeBlock := func(title string, head []string, writeRows func(startRow int) int) {
		// 区块之间空一行
		r++
		f.SetCellStr(sheet, cell(1, r), title)
		_ = f.SetCellStyle(sheet, cell(1, r), cell(len(head), r), bold)
		r++
		for i, h := range head {
			f.SetCellStr(sheet, cell(i+1, r), h)
		}
		_ = f.SetCellStyle(sheet, cell(1, r), cell(len(head), r), bold)
		r++
		r = writeRows(r)
	}

	simpleHead := []string{"根域", "域名", "IP", "端口", "服务", "标题", "状态码"}
	writeAssetRows := func(rows []store.SnapshotAsset) func(int) int {
		return func(start int) int {
			for _, a := range rows {
				f.SetCellStr(sheet, cell(1, start), a.Root)
				f.SetCellStr(sheet, cell(2, start), a.Host)
				f.SetCellStr(sheet, cell(3, start), a.IP)
				f.SetCellStr(sheet, cell(4, start), strconv.Itoa(a.Port))
				f.SetCellStr(sheet, cell(5, start), a.Service)
				f.SetCellStr(sheet, cell(6, start), a.Title)
				f.SetCellStr(sheet, cell(7, start), strconv.Itoa(a.StatusCode))
				start++
			}
			return start
		}
	}

	writeBlock("新增（旧时点不存在）", simpleHead, writeAssetRows(res.Added))
	writeBlock("下线（新时点消失）", simpleHead, writeAssetRows(res.Removed))
	writeBlock("变更（同键指纹变化）",
		[]string{"根域", "域名", "IP", "端口", "服务", "旧标题 → 新标题", "旧状态码 → 新状态码"},
		func(start int) int {
			for _, ch := range res.Changed {
				a := ch.To
				f.SetCellStr(sheet, cell(1, start), a.Root)
				f.SetCellStr(sheet, cell(2, start), a.Host)
				f.SetCellStr(sheet, cell(3, start), a.IP)
				f.SetCellStr(sheet, cell(4, start), strconv.Itoa(a.Port))
				f.SetCellStr(sheet, cell(5, start), a.Service)
				f.SetCellStr(sheet, cell(6, start), ch.From.Title+" → "+a.Title)
				f.SetCellStr(sheet, cell(7, start), strconv.Itoa(ch.From.StatusCode)+" → "+strconv.Itoa(a.StatusCode))
				start++
			}
			return start
		})

	_ = f.SetColWidth(sheet, "A", "A", 22)
	_ = f.SetColWidth(sheet, "B", "F", 26)
	_ = f.SetColWidth(sheet, "G", "G", 12)
	return f, nil
}
