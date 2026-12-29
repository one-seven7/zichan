package export

// report_word.go — 资产测绘报告 Word 模板 v2（v6.14，用户已确认样式）。
// 结构：封面 → 目录 → 一.概述 → 二.工具整理 → 三.资产统计 → 四.高危发现与处置
// → 五.证书与域名到期 → 六.资产清单（6.N 项目名 → 6.N.M 根域名 两级小节）。
// 单项目与全部项目共用构建器：ins 只有一个元素即单项目报告；
// 多元素时概述统计合并全部项目、清单按 6.N 项目分组。
// 封面按用户修改：名称固定「公共网络资产梳理」，时间格式 2006.1.2，人员/单位留空待填。

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"zichan/internal/model"
	"zichan/internal/store"
	"zichan/internal/update"
)

// wordReportTitle 文档主标题；wordReportCoverName 封面「名称」字段文案（用户改定）。
const (
	wordReportTitle     = "资产测绘报告"
	wordReportCoverName = "公共网络资产梳理"
)

// LoadReportInput 从库装载单项目报告数据（资产 + 事件）。
func LoadReportInput(st *store.Store, p *model.Project) (ReportInput, error) {
	assets, _, err := st.ListAssets(p.ID, "", "", "", "", false, 1000000, 0)
	if err != nil {
		return ReportInput{}, err
	}
	events, _, err := st.ListEvents(p.ID, "", 20000, 0)
	if err != nil {
		events = nil // 事件装载失败不阻断资产报告
	}
	// v6.15：封面信息模板（导出弹窗保存的人员/单位/部门，下次导出自动带出）。
	person, _ := st.GetSetting("report_person")
	unit, _ := st.GetSetting("report_unit")
	dept, _ := st.GetSetting("report_dept")
	// v6.17.0：封面 Logo（设置 report_logo 存 data URL，仅支持 PNG）。
	logoRaw, _ := st.GetSetting("report_logo")
	logo, _ := decodeLogoDataURL(logoRaw)
	return ReportInput{Proj: p, Assets: assets, Events: events, ToolVersion: update.Version,
		Person: person, Unit: unit, Dept: dept, Logo: logo}, nil
}

// LoadAllReportInputs 装载全部项目报告数据。
func LoadAllReportInputs(st *store.Store) ([]ReportInput, error) {
	projects, err := st.ListProjects()
	if err != nil {
		return nil, err
	}
	ins := make([]ReportInput, 0, len(projects))
	for _, p := range projects {
		in, err := LoadReportInput(st, p)
		if err != nil {
			return nil, err
		}
		ins = append(ins, in)
	}
	return ins, nil
}

// mkTableW 自定义列宽表格（v6.16.0: 原五列 mkTable 已删除，本函数是唯一表格原语）。
func mkTableW(headers []string, rows [][]string, widths []int, cellSz string) *wEl {
	total := 0
	for _, wd := range widths {
		total += wd
	}
	pr := mk("w:tblPr", nil,
		mk("w:tblW", mkAttrs("w:w", strconv.Itoa(total), "w:type", "dxa")),
		mk("w:tblLayout", mkAttrs("w:type", "fixed")),
		wordBorders(),
	)
	grid := mk("w:tblGrid", nil)
	for _, wd := range widths {
		grid.Children = append(grid.Children, mk("w:gridCol", mkAttrs("w:w", strconv.Itoa(wd))))
	}
	cell := func(text string, bold bool, i int) *wEl {
		w := widths[0]
		if i < len(widths) {
			w = widths[i]
		}
		tcPr := mk("w:tcPr", nil, mk("w:tcW", mkAttrs("w:w", strconv.Itoa(w), "w:type", "dxa")))
		// v6.14：表头 12pt 加粗（用户模板 sz=24 b=1）；数据行默认字号不加粗。
		szHalf := cellSz
		return mk("w:tc", nil, tcPr, mk("w:p", nil, wordRun(text, bold, szHalf)))
	}
	trs := make([]any, 0, len(rows)+3)
	trs = append(trs, pr, grid)
	hc := make([]any, 0, len(headers))
	for i, h := range headers {
		hc = append(hc, cell(h, true, i))
	}
	trs = append(trs, mk("w:tr", nil, hc...))
	for _, r := range rows {
		cells := make([]any, 0, len(r))
		for i, c := range r {
			cells = append(cells, cell(c, false, i))
		}
		trs = append(trs, mk("w:tr", nil, cells...))
	}
	return mk("w:tbl", nil, trs...)
}

// reportCoverRows 封面字段（用户改定：名称固定、时间按天点分格式、人员/单位留空待填）。
// 多项目时目标范围显示项目数。
func reportCoverRows(ins []ReportInput) [][2]string {
	scope := "全部项目（" + strconv.Itoa(len(ins)) + " 个，见第 6 章）"
	if len(ins) == 1 {
		scope = ins[0].Proj.TargetsRaw
	}
	// v6.15：人员/单位填用户在导出弹窗保存的封面信息（空 = 留空待填）。
	person, unit, _ := coverInfo(ins)
	return [][2]string{
		{"名称", wordReportCoverName},
		{"目标范围", scope},
		{"人员", person},
		{"时间", time.Now().Format("2006.1.2")},
		{"单位", unit},
	}
}

// reportStatsRows 统计摘要表。
func reportStatsRows(assets []*model.Asset) [][]string {
	st := computeReportStats(assets)
	return [][]string{
		{"1", "域名总数", strconv.Itoa(st.TotalDomains), "去重后域名（含存活与已下线）"},
		{"2", "在线资产", strconv.Itoa(st.Online), "最近一轮扫描确认存活"},
		{"3", "已下线资产", strconv.Itoa(st.Offline), "连续扫描未再发现，建议核查归属"},
		{"4", "独立 IP", strconv.Itoa(st.IPCount), "解析 / 端口扫描确认"},
		{"5", "独立端口", strconv.Itoa(st.PortCount), "去重端口数"},
		{"6", "CDN / 负载均衡", strconv.Itoa(st.CDNCount), "四层启发式判定命中"},
		{"7", "高危暴露面", strconv.Itoa(st.ExposureCnt), "管理/调试接口公网可达，详见第 4 节"},
		{"8", "敏感信息", strconv.Itoa(st.LeaksCnt), "响应体泄露规则命中，详见第 4 节"},
		{"9", "技术栈种类", strconv.Itoa(st.TechCnt), "指纹识别去重统计"},
	}
}

// coverSignLines 封面底部签署行（单位/部门，v6.15 支持封面信息填写）：
// 16pt 加粗居中；值非空输出「标签：值」，空则输出标签单行待填。
// 单位行 line=360，部门行 before=340 after=330 line=578（对齐用户模板）。
func coverSignLines(person, unit, dept string) []any {
	line := func(text, spacing string) *wEl {
		ppr := mk("w:pPr", nil,
			mk("w:spacing", mkAttrs("w:line", spacing, "w:lineRule", "auto")),
			mk("w:jc", mkAttrs("w:val", "center")))
		return mk("w:p", nil, ppr, wordRun(text, true, "32"))
	}
	deptLine := func(text string) *wEl {
		ppr := mk("w:pPr", nil,
			mk("w:spacing", mkAttrs("w:before", "340", "w:after", "330", "w:line", "578", "w:lineRule", "auto")),
			mk("w:jc", mkAttrs("w:val", "center")))
		return mk("w:p", nil, ppr, wordRun(text, true, "32"))
	}
	unitText := "单位"
	if unit != "" {
		unitText = "单位：" + unit
	}
	deptText := "部门"
	if dept != "" {
		deptText = "部门：" + dept
	}
	return []any{line(unitText, "360"), deptLine(deptText)}
}

// FromReportWord 资产测绘报告 Word v2：单项目（len(ins)==1）或全部项目共用。
func FromReportWord(ins []ReportInput) ([]byte, error) {
	if len(ins) == 0 {
		return nil, fmt.Errorf("无项目数据")
	}
	var merged []*model.Asset
	for _, in := range ins {
		merged = append(merged, in.Assets...)
	}
	// v6.17.0：封面 Logo（多项目取首个非空）；无 Logo 时输出与旧版完全一致。
	var logo []byte
	for _, in := range ins {
		if len(in.Logo) > 0 {
			logo = in.Logo
			break
		}
	}

	// 封面：标题 + 11 空段 + 字段表 + 10 空段 + 单位/部门签署行；整节垂直居中
	//（sectPr vAlign=center，对齐用户模板）。签署行 16pt 加粗居中（单位 line=360；部门 340/330/578）。
	body := []any{
		paraTitle(wordReportTitle),
	}
	if len(logo) > 0 {
		body = append(body, logoPara(logo))
	}
	body = append(body,
		wordPara("center"), wordPara("center"), wordPara("center"), wordPara("center"), wordPara("center"),
		wordPara("center"), wordPara("center"), wordPara("center"), wordPara("center"), wordPara("center"), wordPara("center"),
		coverTable(reportCoverRows(ins)),
		wordPara("center"), wordPara("center"), wordPara("center"), wordPara("center"), wordPara("center"),
		wordPara("center"), wordPara("center"), wordPara("center"), wordPara("center"), wordPara("center"),
	)
	body = append(body, coverSignLines(coverInfo(ins))...)
	body = append(body, sectPrCover(), paraTOCTitle(), paraTOCField(), sectPrPageBreak())

	// 一.概述
	body = append(body, paraH2("一.概述"),
		paraBody12(fmt.Sprintf("本报告基于 zichan（%s）对目标范围的持续监测结果整理，覆盖子域名发现、DNS 解析、端口扫描、HTTP 指纹、网络空间测绘与内容监控六个维度，供资产梳理与暴露面评估使用。", update.Version)),
		paraBody12("资产统计摘要如下表所示："),
		mkTableW([]string{"序号", "指标", "数量", "说明"}, reportStatsRows(merged), []int{673, 2117, 1155, 4385}, "24"),
	)

	// 二.工具整理
	body = append(body, wordToolSection()...)

	// 三.资产统计
	techItems, portItems, srcItems := reportDistributions(merged)
	distTable := func(items [][2]string) [][]string {
		rows := make([][]string, 0, len(items))
		for i, it := range items {
			rows = append(rows, []string{strconv.Itoa(i + 1), it[0], it[1]})
		}
		return rows
	}
	body = append(body, paraH2PB("三.资产统计"),
		paraH3("3.1 技术栈分布"), mkTableW([]string{"序号", "技术栈", "资产数"}, distTable(techItems), []int{866, 3850, 3614}, "24"),
		paraH3("3.2 高频端口分布"), mkTableW([]string{"序号", "端口", "资产数"}, distTable(portItems), []int{874, 3887, 3569}, "24"),
		paraH3("3.3 发现来源分布"), mkTableW([]string{"序号", "来源", "资产数"}, distTable(srcItems), []int{878, 3905, 3560}, "24"),
	)

	// 四.高危发现与处置
	var riskRows [][]string
	n := 1
	for _, r := range aggregateDomains(merged) {
		statusTitle := domainStatusTitle(r)
		danger, advice := wordRiskAdvice(r, statusTitle)
		if danger == "" {
			continue
		}
		riskRows = append(riskRows, []string{strconv.Itoa(n), r.Host,
			strings.Join(intStrings(r.Ports), ","), danger, advice})
		n++
	}
	body = append(body, paraH2PB("四.高危发现与处置"))
	if len(riskRows) == 0 {
		body = append(body, paraBody12("（本轮未发现高危暴露面 / 敏感信息 / 风险登录入口）"))
	} else {
		body = append(body, mkTableW([]string{"序号", "资产", "端口", "风险类型", "处置建议"},
			riskRows, []int{597, 2646, 1280, 1536, 2258}, ""))
	}

	// 五.证书与域名到期
	var tlsRows [][]string
	now := time.Now()
	m := 1
	for _, a := range merged {
		if a.TLSNotAfter == nil {
			continue
		}
		days := int(a.TLSNotAfter.Sub(now).Hours() / 24)
		status := "正常"
		if days < 0 {
			status = "已过期"
		} else if days < 30 {
			status = "临期（30 天内）"
		}
		tlsRows = append(tlsRows, []string{strconv.Itoa(m), hostOrIP(a), a.TLSIssuer,
			a.TLSNotAfter.Format("2006-01-02"), strconv.Itoa(days), status})
		m++
	}
	body = append(body, paraH2PB("五.证书与域名到期"))
	if len(tlsRows) == 0 {
		body = append(body, paraBody12("（本轮未采集到 TLS 证书信息）"))
	} else {
		body = append(body, mkTableW([]string{"序号", "资产", "颁发者", "到期日", "剩余天数", "状态"},
			tlsRows, []int{600, 2316, 1973, 1286, 1029, 1099}, ""))
	}

	// 六.资产清单：6.N 项目名 → 6.N.M 根域名（多项目两级；单项目 6.M 根域名一级）
	body = append(body, paraH2PB("六.资产清单"))
	sec := 0
	for _, in := range ins {
		sec++
		groups := groupByRoot(in.Assets)
		if len(ins) > 1 {
			body = append(body, paraH3("6."+strconv.Itoa(sec)+" "+in.Proj.Name))
		}
		sub := 0
		for _, g := range groups {
			sub++
			heading := "6." + strconv.Itoa(sub) + " " + g.root
			if len(ins) > 1 {
				heading = "6." + strconv.Itoa(sec) + "." + strconv.Itoa(sub) + " " + g.root
			}
			body = append(body, paraH4(heading))
			rows := aggregateDomains(g.assets)
			listRows := make([][]string, 0, len(rows))
			for i, r := range rows {
				statusTitle := domainStatusTitle(r)
				danger, _ := wordRiskAdvice(r, statusTitle)
				listRows = append(listRows, []string{
					strconv.Itoa(i + 1), r.Host,
					strings.Join(r.IPs, ","), strings.Join(intStrings(r.Ports), ","),
					strings.Join(r.Services, ","), statusTitle, danger,
				})
			}
			body = append(body, mkTableW([]string{"序号", "域名", "IP", "端口", "服务", "状态/标题", "风险"},
				listRows, []int{459, 1926, 1849, 924, 769, 1153, 1250}, ""),
				wordPara(""))
		}
	}

	body = append(body, sectPrBody())
	return packDocx(wordDocumentXML(body), logo)
}

// ReportWordFileName Word 报告文件名（单项目带项目名，多项目用汇总名）。
func ReportWordFileName(ins []ReportInput) string {
	if len(ins) == 1 {
		return sanitizeFileName(ins[0].Proj.Name) + "_资产测绘报告_" + time.Now().Format("20060102_150405") + ".docx"
	}
	return wordReportCoverName + "_" + time.Now().Format("20060102_150405") + ".docx"
}
