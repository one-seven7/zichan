package export

// word_build.go — Word 报告内容构建层：
// 聚合口径复用 Excel 导出（groupByRoot + aggregateDomains），风险列派生与
// 文档组装（封面 → 目录 → 工具整理 → 按项目/根域名分节）在此；OOXML 基础层见 word.go。
// v6.13.3：封面恢复人员/单位字段（留空待填，不接入任何个人信息参数）、
// 目录页 + 标题大纲级别 + 单倍行距修复。

import (
	"strconv"
	"strings"
	"time"

	"zichan/internal/model"
	"zichan/internal/store"
)

// wordDocTitle 报告标题（模板封面标题 /「名称」字段共用文案）。
const wordDocTitle = "公共网络资产梳理"

// domainStatusTitle 聚合行「状态/title」列：HTTP 标题优先，其次状态码，两者皆无给占位符。
func domainStatusTitle(r domainRow) string {
	switch {
	case r.Title != "":
		return r.Title
	case r.Status > 0:
		return strconv.Itoa(r.Status) + " " + httpStatusText(r.Status)
	default:
		return "-"
	}
}

// wordRiskAdvice 按优先级派生「危害 / 修改建议」列：
// 敏感信息 > 高危暴露面 > 已下线 > 风险标题 > 存活无响应 > 正常在线。
func wordRiskAdvice(r domainRow, statusTitle string) (string, string) {
	switch {
	case r.Leaks != "":
		return "敏感信息泄露", "核查并下线相关接口，避免密钥 / 内部信息对外暴露"
	case r.Exposure != "":
		return "高危暴露面", "限制此类管理 / 调试接口的公网访问，增加鉴权"
	case r.Removed != nil:
		return "域名已下线", "确认资产归属，必要时在 DNS 处注销防劫持"
	case isRiskTitle(statusTitle):
		return "登录入口暴露公网", "增加登录防护（验证码 / 限流 / 双因素），非必要不对外开放"
	}
	// 存活且带 Web 指纹（端口/协议/响应）但无标题与状态码：疑似非 Web 服务，
	// 仅当组内完全没有 Web 痕迹时才提示（纯域名待探测记录不算）。
	if r.Title == "" && r.Status == 0 && (len(r.Ports) > 0 || len(r.Services) > 0) &&
		r.Server == "" && len(r.IPs) > 0 {
		return "存活但无 Web 响应", "确认服务用途；非业务端口建议关闭或加访问控制"
	}
	return "", ""
}

// isRiskTitle 标题含登录 / 管理等关键词视为风险入口。
func isRiskTitle(title string) bool {
	if title == "" {
		return false
	}
	title = strings.ToLower(title)
	for _, kw := range []string{"登录", "登陆", "管理", "后台", "login", "admin", "dashboard", "console"} {
		if strings.Contains(title, kw) {
			return true
		}
	}
	return false
}

// httpStatusText 常见 HTTP 状态码英文短描述（模板形态「403 Forbidden」）。
func httpStatusText(code int) string {
	switch code {
	case 200:
		return "OK"
	case 301:
		return "Moved Permanently"
	case 302:
		return "Found"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 500:
		return "Internal Server Error"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Service Unavailable"
	case 504:
		return "Gateway Time-out"
	}
	return ""
}

// assetDocRow 单条聚合资产 → 模板五列（表内序号从 1 连续编号，模板口径）。
func assetDocRow(num int, r domainRow) []string {
	statusTitle := domainStatusTitle(r)
	danger, advice := wordRiskAdvice(r, statusTitle)
	return []string{strconv.Itoa(num), r.Host, statusTitle, danger, advice}
}

// wordRowsForRoot 单个根域名组 → 清单行（aggregateDomains 在线优先 + Host 字母序）。
func wordRowsForRoot(g rootGroup) [][]string {
	rows := aggregateDomains(g.assets)
	out := make([][]string, 0, len(rows))
	for i, r := range rows {
		out = append(out, assetDocRow(i+1, r))
	}
	return out
}

// wordGroupsForProject 项目全量资产 → 按根域名分组（保持 groupByRoot 排序）。
func wordGroupsForProject(st *store.Store, p *model.Project) ([]rootGroup, error) {
	assets, _, err := st.ListAssets(p.ID, "", "", "", false, 1000000, 0)
	if err != nil {
		return nil, err
	}
	return groupByRoot(assets), nil
}

// wordCoverParagraphs 封面元素：标题 + 字段表。名称/时间自动填写；人员/单位
// 留空由使用者打印或编辑时补写（v6.13.3 恢复字段、值恒为空，隐私口径不变——
// 程序不写入任何真实姓名 / 单位信息）。
func wordCoverParagraphs() []any {
	return []any{
		paraTitle(wordDocTitle),
		wordPara("center"), // 标题下空行
		coverTable([][2]string{
			{"名称", wordDocTitle},
			{"时间", time.Now().Format("2006.1.2")},
			{"人员", ""},
			{"单位", ""},
		}),
		wordPara("center"),
	}
}

// wordToolSection 工具整理章节（模板固定文案）。
func wordToolSection() []any {
	out := []any{paraH2("1.工具整理"), paraBody12("使用工具:")}
	for _, t := range []string{"subfinder", "Layer子域名挖掘机", "web finder", "httpx"} {
		out = append(out, paraBody12(t))
	}
	out = append(out, paraBody12(""))
	out = append(out, paraBody12("搜索引擎:"))
	for _, t := range []string{"fofa", "360网络空间测绘", "censys", "certspotter", "chinaz", "github", "intelx", "shodan", "urlscan", "zoomeye"} {
		out = append(out, paraBody12(t))
	}
	return out
}

// buildWordDoc 生成 docx：封面 → 目录页 → 工具整理 → 每项目一章、章内每根域名一表 → 分节分页。
func buildWordDoc(st *store.Store, projects []*model.Project) ([]byte, error) {
	body := wordCoverParagraphs()
	body = append(body, sectPrPageBreak()) // 封面独立一页
	// v6.13.3 目录页：TOC 域取 1-2 级大纲（章 paraH2=一级、根域名小节 paraH3=二级），
	// 打开文档时 Word/WPS 按 settings.xml updateFields 自动重算生成条目。
	body = append(body, paraTOCTitle(), paraTOCField(), sectPrPageBreak()) // 目录独立一页
	body = append(body, wordToolSection()...)

	sec := 1
	for _, p := range projects {
		groups, err := wordGroupsForProject(st, p)
		if err != nil {
			return nil, err
		}
		sec++
		body = append(body, paraH2(strconv.Itoa(sec)+"."+p.Name+"域名"))
		for _, g := range groups {
			body = append(body, paraH3(g.root))
			body = append(body, mkTable(docHeaders, wordRowsForRoot(g)))
			body = append(body, wordPara(""), sectPrPageBreak()) // 每表独占一页
		}
	}
	if len(projects) == 0 {
		body = append(body, paraBody12("（暂无项目）"))
	}
	body = append(body, sectPrBody())
	return packDocx(wordDocumentXML(body))
}

// FromAllProjectsWord 全部项目导出为一份 Word 整备报告（docx 字节流）。
// 时间固定取导出当天（模板时间格式 2006.1.2）；封面人员 / 单位留空待填（v6.13.3）。
func FromAllProjectsWord(st *store.Store) ([]byte, error) {
	projects, err := st.ListProjects()
	if err != nil {
		return nil, err
	}
	return buildWordDoc(st, projects)
}

// FromProjectWord 单个项目导出为同一模板结构的 Word 整备报告。
func FromProjectWord(st *store.Store, proj *model.Project) ([]byte, error) {
	return buildWordDoc(st, []*model.Project{proj})
}

// DocFileName 单项目 Word 报告文件名。
func DocFileName(proj *model.Project) string {
	return sanitizeFileName(proj.Name) + "_资产梳理报告_" + time.Now().Format("20060102_150405") + ".docx"
}

// AllDocFileName 全部项目 Word 报告文件名。
func AllDocFileName() string {
	return "公共网络资产梳理_" + time.Now().Format("20060102_150405") + ".docx"
}

