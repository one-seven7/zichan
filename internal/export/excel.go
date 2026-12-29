// Package export 将项目资产导出为 Excel（汇总 sheet + 每个输入根域名一个 sheet）。
package export

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xuri/excelize/v2"

	"zichan/internal/model"
	"zichan/internal/store"
)

// headers 明细 sheet 通用表头。
var headers = []string{"序号", "域名/Host", "IP", "端口", "服务", "协议", "标题", "Server", "状态码", "CDN", "来源", "指纹", "标签", "备注", "首次发现", "最后在线", "状态"}

// domainHeaders 域名汇总表头（一行一个域名，多 IP / 多端口合并）。
var domainHeaders = []string{"序号", "域名", "IP", "端口", "服务", "标题", "Server", "状态码", "CDN/负载均衡", "来源", "首次发现", "最后在线", "状态"}

// FromProjectDomains 导出「仅域名」工作簿：每个根域名 sheet 内一行一个域名，
// 该域名的全部 IP / 端口 / 服务合并进同一行（逗号分隔），并按变动状态标色。
// v6.15：汇总 sheet 接入封面模板（人员/单位/部门，导出面板填写或已存模板）。
func FromProjectDomains(st *store.Store, proj *model.Project, person, unit, dept string) (*excelize.File, error) {
	assets, _, err := st.ListAssets(proj.ID, "", "", "", "", false, 1000000, 0)
	if err != nil {
		return nil, err
	}
	allDomains := aggregateDomains(assets)
	f := excelize.NewFile()
	const summarySheet = "汇总"
	f.SetSheetName("Sheet1", summarySheet)
	titleCell, _ := excelize.CoordinatesToCellName(1, 1)
	f.SetCellValue(summarySheet, titleCell, "域名汇总 - "+proj.Name)
	f.SetCellStr(summarySheet, "A2", "备注")
	f.SetCellStr(summarySheet, "B2", proj.Remark)
	f.SetCellStr(summarySheet, "A3", "目标输入")
	f.SetCellStr(summarySheet, "B3", proj.TargetsRaw)
	f.SetCellStr(summarySheet, "A4", "导出时间")
	f.SetCellStr(summarySheet, "B4", time.Now().Format("2006-01-02 15:04:05"))
	// v6.15：封面三行（值可为空，与 Word 封面留空待填口径一致）。
	f.SetCellStr(summarySheet, "A5", "人员")
	f.SetCellStr(summarySheet, "B5", person)
	f.SetCellStr(summarySheet, "A6", "单位")
	f.SetCellStr(summarySheet, "B6", unit)
	f.SetCellStr(summarySheet, "A7", "部门")
	f.SetCellStr(summarySheet, "B7", dept)
	f.SetCellStr(summarySheet, "A8", "域名数")
	f.SetCellValue(summarySheet, "B8", len(allDomains))
	groups := groupByRoot(assets)
	row := 9
	f.SetCellStr(summarySheet, cell(1, row), "根域名/目标")
	f.SetCellStr(summarySheet, cell(2, row), "域名数")
	f.SetCellStr(summarySheet, cell(3, row), "Sheet 名")
	for _, g := range groups {
		domains := aggregateDomains(g.assets)
		row++
		f.SetCellStr(summarySheet, cell(1, row), g.root)
		f.SetCellValue(summarySheet, cell(2, row), len(domains))
		f.SetCellStr(summarySheet, cell(3, row), g.sheet)
		writeDomainSheet(f, g.sheet, domains)
	}
	if len(groups) == 0 {
		writeDomainSheet(f, "空", nil)
	}
	return f, nil
}

// rootGroup 按根域名分组。
type rootGroup struct {
	root   string
	sheet  string
	assets []*model.Asset
}

// groupByRoot 按 Root 分组并排序（在线资产优先，Host 字母序）。
func groupByRoot(assets []*model.Asset) []rootGroup {
	m := map[string][]*model.Asset{}
	for _, a := range assets {
		r := a.Root
		if r == "" {
			r = "未归属"
		}
		m[r] = append(m[r], a)
	}
	roots := make([]string, 0, len(m))
	for r := range m {
		roots = append(roots, r)
	}
	sort.Strings(roots)
	used := map[string]bool{}
	out := make([]rootGroup, 0, len(roots))
	for _, r := range roots {
		list := m[r]
		sort.Slice(list, func(i, j int) bool {
			if (list[i].RemovedAt == nil) != (list[j].RemovedAt == nil) {
				return list[i].RemovedAt == nil
			}
			if list[i].Host != list[j].Host {
				return list[i].Host < list[j].Host
			}
			return list[i].Port < list[j].Port
		})
		out = append(out, rootGroup{root: r, sheet: sheetName(r, used), assets: list})
	}
	return out
}

// sheetName 生成合法的 Excel sheet 名（去除非法字符，限 31 字节，防重名）。
func sheetName(root string, used map[string]bool) string {
	name := root
	for _, bad := range []string{":", "\\", "/", "?", "*", "[", "]"} {
		name = strings.ReplaceAll(name, bad, "_")
	}
	if len(name) > 28 {
		// 按字符截断避免截断多字节字符中间
		runes := []rune(name)
		if len(runes) > 28 {
			runes = runes[:28]
		}
		name = string(runes)
	}
	base, i := name, 1
	for used[name] {
		suffix := fmt.Sprintf("~%d", i)
		if len(base) > 31-len(suffix) {
			runes := []rune(base)
			base = string(runes[:31-len(suffix)])
		}
		name = base + suffix
		i++
	}
	used[name] = true
	return name
}

// writeDomainSheet 写入一个「一行一个域名」的 sheet（v6.7.0：StreamWriter 流式写入）。
func writeDomainSheet(f *excelize.File, sheet string, rows []domainRow) {
	f.NewSheet(sheet)
	sw, err := f.NewStreamWriter(sheet)
	if err != nil {
		return
	}
	headCells := make([]any, len(domainHeaders))
	for i, h := range domainHeaders {
		headCells[i] = h
	}
	_ = sw.SetRow("A1", headCells)
	redStyle, _ := f.NewStyle(&excelize.Style{Font: &excelize.Font{Color: "F85149"}})
	greenStyle, _ := f.NewStyle(&excelize.Style{Font: &excelize.Font{Color: "3FB950"}})
	for i, r := range rows {
		rowNum := i + 2
		status := "在线"
		if r.Removed != nil {
			status = "已下线"
		}
		cells := []any{i + 1, r.Host, strings.Join(r.IPs, ","),
			strings.Join(intStrings(r.Ports), ","),
			strings.Join(r.Services, ","), r.Title, r.Server, r.Status, cdnText(r.CDN),
			r.Source, r.First.Format("2006-01-02 15:04"), r.Last.Format("2006-01-02 15:04"), status}
		opts := excelize.RowOpts{}
		switch changeColor(r.Change) {
		case "F85149":
			opts.StyleID = redStyle
		case "3FB950":
			opts.StyleID = greenStyle
		}
		ac, _ := excelize.CoordinatesToCellName(1, rowNum)
		_ = sw.SetRow(ac, cells, opts)
	}
	_ = sw.Flush()
}

// domainRow 域名聚合行（一行 = 一个域名，多 IP / 多端口合并）。
type domainRow struct {
	// v6.16.0: TLS/tech fields for the v2 domain sheet (first non-empty per group);
	// fixes the 13-headers/12-values column shift in writeDomainSheet-v2.
	TLSNotAfter *time.Time
	Tech        string
	Host     string
	Root     string
	IPs      []string
	Ports    []int
	Services []string
	Title    string
	Server   string
	Status   int
	CDN      bool
	Source   string
	First    time.Time
	Last     time.Time
	Removed  *time.Time
	Change   string // 最近变动类型（标色用）
	// v6.13.0 Word 报告风险列派生用（组内取首个非空值）：
	Leaks    string // 敏感信息泄露发现（JSON）
	Exposure string // 高危暴露面命中（JSON）
}

// aggregateDomains 将资产列表按域名聚合：同一域名的全部 IP / 端口 / 服务合并为一行。
// 纯端口型资产（Host 为空）以 IP 作为域名列；组内标题/Server/状态码取首个非空值；
// 任一组成资产变动（红优先）或任一组成资产为 CDN 时整行标记。
func aggregateDomains(assets []*model.Asset) []domainRow {
	order := []string{}
	groups := map[string]*domainRow{}
	for _, a := range assets {
		key := a.Host
		if key == "" {
			key = a.IP
		}
		if key == "" {
			key = "-"
		}
		g, ok := groups[key]
		if !ok {
			g = &domainRow{Host: key, Root: a.Root, First: a.FirstSeenAt, Last: a.LastSeenAt}
			groups[key] = g
			order = append(order, key)
		}
		if a.IP != "" {
			g.IPs = dedupStrings(g.IPs, a.IP)
		}
		if a.Port > 0 {
			g.Ports = dedupInts(g.Ports, a.Port)
		}
		if a.Service != "" {
			g.Services = dedupStrings(g.Services, a.Service)
		}
		if g.Title == "" {
			g.Title = a.Title
		}
		if g.Server == "" {
			g.Server = a.Server
		}
		// v6.13.0 Word 报告风险列派生：组内取首个非空的敏感信息 / 暴露面。
		if g.Leaks == "" {
			g.Leaks = a.Leaks
		}
		if g.Exposure == "" {
			g.Exposure = a.Exposure
		}
		// v6.16.0: merge TLS earliest-expiry and first non-empty tech per group.
		if a.TLSNotAfter != nil && (g.TLSNotAfter == nil || a.TLSNotAfter.Before(*g.TLSNotAfter)) {
			t := *a.TLSNotAfter
			g.TLSNotAfter = &t
		}
		if g.Tech == "" {
			g.Tech = a.Tech
		}
		if g.Status == 0 {
			g.Status = a.StatusCode
		}
		if a.CDN {
			g.CDN = true
		}
		if g.Source == "" {
			g.Source = a.Source
		}
		if a.FirstSeenAt.Before(g.First) {
			g.First = a.FirstSeenAt
		}
		if a.LastSeenAt.After(g.Last) {
			g.Last = a.LastSeenAt
		}
		if a.RemovedAt != nil {
			t := *a.RemovedAt
			g.Removed = &t
		}
		switch a.LastChangeType {
		case "changed", "removed":
			g.Change = a.LastChangeType
		case "first_seen", "back":
			if g.Change != "changed" && g.Change != "removed" {
				g.Change = a.LastChangeType
			}
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return order[i] < order[j] })
	out := make([]domainRow, 0, len(order))
	for _, k := range order {
		g := groups[k]
		sort.Strings(g.IPs)
		sort.Ints(g.Ports)
		out = append(out, *g)
	}
	return out
}

// dedupStrings 去重追加（保持顺序）。
func dedupStrings(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// dedupInts 去重追加（保持顺序）。
func dedupInts(list []int, v int) []int {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// intStrings int 列表转字符串列表。
func intStrings(list []int) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		out = append(out, strconv.Itoa(v))
	}
	return out
}

// changeColor 变动类型 → 行字体色（变更/下线红，新增/上线绿，无变动空）。
func changeColor(ct string) string {
	switch ct {
	case "changed", "removed":
		return "F85149"
	case "first_seen", "back":
		return "3FB950"
	}
	return ""
}

// cdnText CDN 布尔转文本。
func cdnText(b bool) string {
	if b {
		return "是"
	}
	return ""
}

// cell 生成 A1 风格单元格坐标。
func cell(col, row int) string {
	c, _ := excelize.CoordinatesToCellName(col, row)
	return c
}

// sanitizeFileName 文件名消毒：Windows / Linux 非法字符与空格替换为下划线
// （v6.13.0 从 FileName 拆出，Word 报告文件名复用）。
func sanitizeFileName(name string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '/', '\\', ':', '*', '?', '"', '<', '>', '|', ' ':
			return '_'
		}
		return r
	}, name)
}

// FileName 生成导出文件名，domainsOnly 时追加「仅域名」后缀。
func FileName(proj *model.Project, domainsOnly bool) string {
	suffix := ""
	if domainsOnly {
		suffix = "_仅域名"
	}
	return sanitizeFileName(proj.Name) + suffix + "_" + time.Now().Format("20060102_150405") + ".xlsx"
}
