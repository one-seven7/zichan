package export

// report_excel.go — 资产台账 Excel 模板 v2（v6.14 预览版）。
// 与旧版（汇总+按根域分页）的区别：集中式 6 sheet、专业排版（深蓝表头/边框/
// 冻结/筛选/条件着色）、新增 高危发现/证书到期/事件 三个专题页。
// 入参为解耦的 ReportInput（预览程序与正式路由都能喂）。

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xuri/excelize/v2"

	"zichan/internal/model"
)

// ReportInput 报告导出统一入参。
type ReportInput struct {
	Proj        *model.Project
	Assets      []*model.Asset
	Events      []*model.AssetEvent
	ToolVersion string
	// Logo v6.17.0 封面 Logo（PNG 字节，来自设置 report_logo；nil=无，输出与旧版一致）。
	Logo         []byte
	// v6.15 封面信息（导出弹窗填写，随封面模板保存复用；空 = 留空待填）。
	Person string
	Unit   string
	Dept   string
}

// coverInfo 多项目报告的封面信息取第一个非空值（封面模板全局共用一份）。
func coverInfo(ins []ReportInput) (person, unit, dept string) {
	for _, in := range ins {
		if person == "" {
			person = in.Person
		}
		if unit == "" {
			unit = in.Unit
		}
		if dept == "" {
			dept = in.Dept
		}
	}
	return
}

// reportPalette 模板配色（深蓝表头 / 状态色）。
const (
	repHeadFill   = "1F4E79"
	repHeadText   = "FFFFFF"
	repGreen      = "1E7E34"
	repRed        = "C0392B"
	repGray       = "808080"
	repAccent     = "2E75B6"
	repBorderGray = "B0B7C3"
)

// reportStats 扫描统计（总览与 Word 摘要共用）。
type reportStats struct {
	TotalDomains int // 去重域名数（含纯端口行排除）
	Online       int
	Offline      int
	IPCount      int
	PortCount    int // 独立端口数
	CDNCount     int
	ExposureCnt  int
	LeaksCnt     int
	TechCnt      int
}

func reportDomainKey(a *model.Asset) string {
	if a.Host != "" {
		return a.Host
	}
	return a.IP
}

func computeReportStats(assets []*model.Asset) reportStats {
	domains := map[string]bool{}
	ips := map[string]bool{}
	ports := map[int]bool{}
	st := reportStats{}
	tech := map[string]bool{}
	for _, a := range assets {
		if a.Host != "" {
			domains[a.Host] = true
		}
		if a.IP != "" {
			ips[a.IP] = true
		}
		if a.Port > 0 {
			ports[a.Port] = true
		}
		if a.CDN {
			st.CDNCount++
		}
		if a.Exposure != "" {
			st.ExposureCnt++
		}
		if a.Leaks != "" {
			st.LeaksCnt++
		}
		for _, t := range strings.Split(a.Tech, ",") {
			if t = strings.TrimSpace(t); t != "" {
				tech[t] = true
			}
		}
		if a.RemovedAt != nil {
			st.Offline++
		} else {
			st.Online++
		}
	}
	st.TotalDomains = len(domains)
	st.IPCount = len(ips)
	st.PortCount = len(ports)
	st.TechCnt = len(tech)
	return st
}

// countTop 统计列表出现次数取前 n（通用小工具）。
func countTop(items []string, n int) [][2]string {
	cnt := map[string]int{}
	for _, s := range items {
		if s != "" {
			cnt[s]++
		}
	}
	type kv struct {
		k string
		v int
	}
	var arr []kv
	for k, v := range cnt {
		arr = append(arr, kv{k, v})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].v != arr[j].v {
			return arr[i].v > arr[j].v
		}
		return arr[i].k < arr[j].k
	})
	out := make([][2]string, 0, n)
	for i, x := range arr {
		if i >= n {
			break
		}
		out = append(out, [2]string{x.k, strconv.Itoa(x.v)})
	}
	return out
}

// repStyles 预构建样式集（一次构建多 sheet 复用）。
type repStyles struct {
	head, cell, green, red, gray, title, statNum, statLabel, warn int
}

func buildRepStyles(f *excelize.File) repStyles {
	must := func(style int, err error) int {
		if err != nil {
			return 0
		}
		return style
	}
	border := []excelize.Border{
		{Type: "left", Style: 1, Color: repBorderGray},
		{Type: "right", Style: 1, Color: repBorderGray},
		{Type: "top", Style: 1, Color: repBorderGray},
		{Type: "bottom", Style: 1, Color: repBorderGray},
	}
	head := must(f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: repHeadText, Size: 11},
		Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{repHeadFill}},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Border:    border,
	}))
	cell := must(f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Size: 11},
		Alignment: &excelize.Alignment{Vertical: "center"},
		Border:    border,
	}))
	green := must(f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Size: 11, Color: repGreen},
		Alignment: &excelize.Alignment{Vertical: "center"},
		Border:    border,
	}))
	red := must(f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Size: 11, Color: repRed},
		Alignment: &excelize.Alignment{Vertical: "center"},
		Border:    border,
	}))
	gray := must(f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Size: 11, Color: repGray, Italic: true},
		Alignment: &excelize.Alignment{Vertical: "center"},
		Border:    border,
	}))
	title := must(f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Size: 18, Color: repHeadFill},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
	}))
	statNum := must(f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Size: 20, Color: repAccent},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Border:    border,
	}))
	statLabel := must(f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Size: 11},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"DEEBF7"}},
		Border:    border,
	}))
	warn := must(f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Size: 11, Color: repRed, Bold: true},
		Alignment: &excelize.Alignment{Vertical: "center"},
		Border:    border,
	}))
	return repStyles{head: head, cell: cell, green: green, red: red, gray: gray,
		title: title, statNum: statNum, statLabel: statLabel, warn: warn}
}

// rowStyleByAsset 行着色：下线灰、暴露面红、在线绿。
func rowStyleByAsset(a *model.Asset, st repStyles) int {
	switch {
	case a.Exposure != "":
		return st.red
	case a.RemovedAt != nil:
		return st.gray
	default:
		return st.green
	}
}

// writeHeaderRow 写表头行（统一样式）。
func writeHeaderRow(f *excelize.File, sheet string, row int, headers []string, st repStyles) {
	for i, h := range headers {
		c, _ := excelize.CoordinatesToCellName(i+1, row)
		_ = f.SetCellValue(sheet, c, h)
		_ = f.SetCellStyle(sheet, c, c, st.head)
	}
}

// writeCellStr 带样式写单元格。
func writeCellStr(f *excelize.File, sheet, col string, row int, v any, style int) {
	c, _ := excelize.CoordinatesToCellName(colIdx(col), row)
	_ = f.SetCellValue(sheet, c, v)
	_ = f.SetCellStyle(sheet, c, c, style)
}

var colLetters = []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z"}

func colIdx(letter string) int {
	for i, l := range colLetters {
		if l == letter {
			return i + 1
		}
	}
	return 1
}

// FromReportExcel 资产台账 Excel v2：总览/明细/域名聚合/高危发现/证书到期/事件。
// 单项目（len(ins)==1）与全部项目共用：多项目时各 sheet 追加「项目」列、
// 总览追加按项目统计表。
func FromReportExcel(ins []ReportInput) (*excelize.File, error) {
	if len(ins) == 0 {
		return nil, fmt.Errorf("无项目数据")
	}
	multi := len(ins) > 1
	f := excelize.NewFile()
	st := buildRepStyles(f)
	var assets []*model.Asset
	var allEvents []*model.AssetEvent
	projNames := map[string]string{}
	for _, in := range ins {
		projNames[in.Proj.ID] = in.Proj.Name
		assets = append(assets, in.Assets...)
		allEvents = append(allEvents, in.Events...)
	}
	stats := computeReportStats(assets)

	// ---------- Sheet1 总览 ----------
	const ov = "总览"
	f.SetSheetName("Sheet1", ov)
	reportTitle := "资产台账 — " + ins[0].Proj.Name
	if multi {
		reportTitle = "资产台账 — 全部项目（" + strconv.Itoa(len(ins)) + " 个）"
	}
	_ = f.MergeCell(ov, "A1", "H1")
	_ = f.SetCellValue(ov, "A1", reportTitle)
	_ = f.SetCellStyle(ov, "A1", "A1", st.title)
	_ = f.SetRowHeight(ov, 1, 32)
	scope := ins[0].Proj.TargetsRaw
	if multi {
		scope = "全部项目（见资产明细「项目」列）"
	}
	writeCellStr(f, ov, "A", 2, "目标范围: "+scope, 0)
	writeCellStr(f, ov, "A", 3, "扫描周期截至: "+time.Now().Format("2006-01-02 15:04")+
		"    工具版本: zichan "+ins[0].ToolVersion, 0)
	// 指标卡（两行：数字 + 标签，各 4 块）
	cards := []struct {
		label string
		val   string
	}{
		{"域名数", strconv.Itoa(stats.TotalDomains)},
		{"在线资产", strconv.Itoa(stats.Online)},
		{"已下线", strconv.Itoa(stats.Offline)},
		{"独立 IP", strconv.Itoa(stats.IPCount)},
		{"独立端口", strconv.Itoa(stats.PortCount)},
		{"CDN 资产", strconv.Itoa(stats.CDNCount)},
		{"高危暴露面", strconv.Itoa(stats.ExposureCnt)},
		{"敏感信息", strconv.Itoa(stats.LeaksCnt)},
	}
	for i, c := range cards {
		startCol := colLetters[i*2+1]
		endCol := colLetters[i*2+2]
		_ = f.MergeCell(ov, startCol+"5", endCol+"6")
		_ = f.SetCellValue(ov, startCol+"5", c.val)
		_ = f.SetCellStyle(ov, startCol+"5", endCol+"6", st.statNum)
		_ = f.MergeCell(ov, startCol+"7", endCol+"7")
		_ = f.SetCellValue(ov, startCol+"7", c.label)
		_ = f.SetCellStyle(ov, startCol+"7", endCol+"7", st.statLabel)
	}
	_ = f.SetColWidth(ov, "A", "P", 11)
	// 分布表：技术栈 / 端口 / 来源 Top8
	techItems, portItems, srcItems := reportDistributions(assets)
	dist := func(startRow int, name string, items [][2]string) {
		writeCellStr(f, ov, "A", startRow, name, st.head)
		writeCellStr(f, ov, "B", startRow, "数量", st.head)
		for i, it := range items {
			writeCellStr(f, ov, "A", startRow+1+i, it[0], st.cell)
			writeCellStr(f, ov, "B", startRow+1+i, it[1], st.cell)
		}
	}
	dist(9, "技术栈分布", techItems)
	dist(19, "端口分布", portItems)
	dist(29, "来源分布", srcItems)
	// v6.14 全项目导出：按项目统计表
	if multi {
		base := 39
		writeCellStr(f, ov, "A", base-1, "按项目统计", st.head)
		for i, h := range []string{"项目", "域名数", "在线", "下线", "高危暴露面"} {
			writeCellStr(f, ov, colLetters[i], base, h, st.head)
		}
		for j, in2 := range ins {
			r := base + 1 + j
			ps := computeReportStats(in2.Assets)
			row := []string{in2.Proj.Name, strconv.Itoa(ps.TotalDomains), strconv.Itoa(ps.Online), strconv.Itoa(ps.Offline), strconv.Itoa(ps.ExposureCnt)}
			for i, v := range row {
				writeCellStr(f, ov, colLetters[i], r, v, st.cell)
			}
		}
	}

	// ---------- Sheet2 资产明细 ----------
	const dt = "资产明细"
	_, _ = f.NewSheet(dt)
	detailHeads := []string{"域名/Host", "IP", "端口", "协议", "服务", "标题", "技术栈", "状态码",
		"CDN", "TLS 颁发者", "TLS 到期", "来源", "指纹", "状态"}
	if multi {
		detailHeads = append(detailHeads, "项目")
	}
	writeHeaderRow(f, dt, 1, detailHeads, st)
	for i, a := range assets {
		row := i + 2
		style := rowStyleByAsset(a, st)
		tls := ""
		if a.TLSNotAfter != nil {
			tls = a.TLSNotAfter.Format("2006-01-02")
		}
		status := "在线"
		if a.RemovedAt != nil {
			status = "已下线"
		}
		vals := []any{hostOrIP(a), a.IP, a.Port, a.Scheme, a.Service, a.Title, a.Tech,
			a.StatusCode, cdnText(a.CDN), a.TLSIssuer, tls, a.Source, a.Fingerprint, status}
			if multi {
				vals = append(vals, projNames[a.ProjectID])
			}
		for j, v := range vals {
			writeCellStr(f, dt, colLetters[j], row, v, style)
		}
	}
	endCell, _ := excelize.CoordinatesToCellName(len(detailHeads), len(assets)+1)
	_ = f.AutoFilter(dt, "A1:"+endCell, nil)
	_ = f.SetPanes(dt, &excelize.Panes{Freeze: true, Split: false, XSplit: 0, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft"})
	widths := []float64{22, 15, 8, 8, 10, 24, 18, 9, 7, 14, 12, 14, 18, 9}
	if multi {
		widths = append(widths, 14)
	}
	for i, w := range widths {
		_ = f.SetColWidth(dt, colLetters[i], colLetters[i], w)
	}

	// ---------- Sheet3 域名聚合 ----------
	_, _ = f.NewSheet("域名聚合")
	writeDomainSheetV2(f, "域名聚合", aggregateDomains(assets), st)

	// ---------- Sheet4 高危发现 ----------
	const hd = "高危发现"
	_, _ = f.NewSheet(hd)
	hdHeads := []string{"资产", "类型", "命中详情", "处置建议"}
	if multi {
		hdHeads = append(hdHeads, "项目")
	}
	writeHeaderRow(f, hd, 1, hdHeads, st)
	row := 2
	for _, a := range assets {
		if a.Exposure != "" {
			for _, hit := range parseReportExposure(a.Exposure) {
				writeCellStr(f, hd, "A", row, hostOrIP(a)+":"+strconv.Itoa(a.Port), st.red)
				writeCellStr(f, hd, "B", row, "高危暴露面", st.red)
				writeCellStr(f, hd, "C", row, hit["path"]+" ("+hit["note"]+")", st.cell)
				writeCellStr(f, hd, "D", row, "限制公网访问 / 增加鉴权 / 关闭非必要接口", st.cell)
				if multi {
					writeCellStr(f, hd, "E", row, projNames[a.ProjectID], st.cell)
				}
				row++
			}
		}
		if a.Leaks != "" {
			for _, lk := range parseReportLeaks(a.Leaks) {
				writeCellStr(f, hd, "A", row, hostOrIP(a)+":"+strconv.Itoa(a.Port), st.red)
				writeCellStr(f, hd, "B", row, "敏感信息", st.red)
				writeCellStr(f, hd, "C", row, lk, st.cell)
				writeCellStr(f, hd, "D", row, "核查并下线相关接口，避免密钥/内部信息外泄", st.cell)
				if multi {
					writeCellStr(f, hd, "E", row, projNames[a.ProjectID], st.cell)
				}
				row++
			}
		}
	}

	// ---------- Sheet5 证书与到期 ----------
	const ce = "证书与到期"
	_, _ = f.NewSheet(ce)
	ceHeads := []string{"域名", "颁发者", "到期日", "剩余天数", "状态"}
	if multi {
		ceHeads = append(ceHeads, "项目")
	}
	writeHeaderRow(f, ce, 1, ceHeads, st)
	row = 2
	now := time.Now()
	for _, a := range assets {
		if a.TLSNotAfter == nil {
			continue
		}
		days := int(a.TLSNotAfter.Sub(now).Hours() / 24)
		status, style := "正常", st.green
		if days < 30 {
			status, style = "临期，请尽快续期", st.warn
		}
		if a.TLSNotAfter.Before(now) {
			status, style = "已过期", st.red
		}
		writeCellStr(f, ce, "A", row, hostOrIP(a), st.cell)
		writeCellStr(f, ce, "B", row, a.TLSIssuer, st.cell)
		writeCellStr(f, ce, "C", row, a.TLSNotAfter.Format("2006-01-02"), st.cell)
		writeCellStr(f, ce, "D", row, days, style)
		writeCellStr(f, ce, "E", row, status, style)
		if multi {
			writeCellStr(f, ce, "F", row, projNames[a.ProjectID], st.cell)
		}
		row++
	}

	// ---------- Sheet6 变动事件 ----------
	const ev = "变动事件"
	_, _ = f.NewSheet(ev)
	// v6.16.0 fix: multi-project export writes a per-row project column - the
	// header must include it too (data column G previously had no header), and
	// the redundant explicit G-cell write (same value twice) is dropped.
	evHead := []string{"时间", "类型", "域名", "IP", "端口", "详情"}
	if multi {
		evHead = append(evHead, "项目")
	}
	writeHeaderRow(f, ev, 1, evHead, st)
	for i, e := range allEvents {
		row := i + 2
		style := st.cell
		if e.Type == "removed" || e.Type == "changed" || e.Type == "exposure" ||
			e.Type == "content_changed" || e.Type == "tls_expiry" || e.Type == "domain_expiry" {
			style = st.red
		} else if e.Type == "first_seen" || e.Type == "back" {
			style = st.green
		}
		vals := []any{e.CreatedAt.Format("2006-01-02 15:04"), e.Type, e.Host, e.IP, e.Port, e.Detail}
		if multi {
			vals = append(vals, projNames[e.ProjectID])
		}
		for j, v := range vals {
			writeCellStr(f, ev, colLetters[j], row, v, style)
		}
	}
	_ = f.SetColWidth(ev, "F", "F", 60)
	return f, nil
}

// reportDistributions 技术/端口/来源 Top8。
func reportDistributions(assets []*model.Asset) ([][2]string, [][2]string, [][2]string) {
	var tech, ports, srcs []string
	for _, a := range assets {
		for _, t := range strings.Split(a.Tech, ",") {
			tech = append(tech, strings.TrimSpace(t))
		}
		if a.Port > 0 {
			ports = append(ports, strconv.Itoa(a.Port))
		}
		srcs = append(srcs, a.Source)
	}
	return countTop(tech, 8), countTop(ports, 8), countTop(srcs, 8)
}

// tlsCellText TLS 到期列文本（nil 安全）。
func tlsCellText(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format("2006-01-02")
}

// writeDomainSheetV2 域名聚合 sheet（带 TLS/技术栈列与状态着色）。
func writeDomainSheetV2(f *excelize.File, sheet string, rows []domainRow, st repStyles) {
	head := []string{"域名", "IP", "端口", "服务", "标题", "技术栈", "状态码", "CDN", "TLS 到期", "来源", "首次发现", "最后在线", "状态"}
	writeHeaderRow(f, sheet, 1, head, st)
	for i, r := range rows {
		rowNum := i + 2
		status, style := "在线", st.green
		if r.Removed != nil {
			status, style = "已下线", st.gray
		} else if r.Change == "changed" || r.Change == "removed" {
			style = st.red
		} else if r.Change == "first_seen" || r.Change == "back" {
			style = st.green
		}
		vals := []any{r.Host, strings.Join(r.IPs, ", "), strings.Join(intStrings(r.Ports), ","),
			strings.Join(r.Services, ","), r.Title, r.Tech, r.Status, cdnText(r.CDN),
			tlsCellText(r.TLSNotAfter), r.Source, r.First.Format("2006-01-02"), r.Last.Format("2006-01-02"), status}
		for j, v := range vals {
			writeCellStr(f, sheet, colLetters[j], rowNum, v, style)
		}
	}
	widths := []float64{24, 26, 16, 12, 26, 16, 9, 7, 12, 14, 12, 12, 9}
	for i, w := range widths {
		_ = f.SetColWidth(sheet, colLetters[i], colLetters[i], w)
	}
}

// parseReportExposure 暴露面 JSON → [{path,note}]。
func parseReportExposure(jsonStr string) []map[string]string {
	var arr []map[string]string
	_ = jsonUnmarshalReport(jsonStr, &arr)
	return arr
}

// parseReportLeaks 敏感信息 JSON → 字符串摘要。
func parseReportLeaks(jsonStr string) []string {
	var arr []struct {
		Rule string `json:"rule"`
	}
	if jsonUnmarshalReport(jsonStr, &arr) != nil {
		return nil
	}
	var out []string
	for _, a := range arr {
		out = append(out, a.Rule)
	}
	return out
}

func hostOrIP(a *model.Asset) string {
	if a.Host != "" {
		return a.Host
	}
	return a.IP
}

// jsonUnmarshalReport 包内转发（report 系列专用）。
func jsonUnmarshalReport(data string, v any) error {
	return json.Unmarshal([]byte(data), v)
}
