package web

// 设置页「外部工具管理」与「平台 Key 验证」处理器。
//
// 外部工具闭环：列表（安装/启用状态）→ 下载安装（后台任务+进度）→
// 一键启用（把安装路径写入 settings 表 tool_* 键，扫描时即生效）。

import (
	"encoding/json"
	"net/http"
	"runtime"
	"strings"

	"zichan/internal/tools"
)

// toolSettingsKeys 工具名 -> settings 表键。
var toolSettingsKeys = map[string]string{
	"subfinder": "tool_subfinder",
	"naabu":     "tool_naabu",
	"httpx":     "tool_httpx",
	"oneforall": "tool_oneforall",
}

// verifyCredKeys 验证平台名 -> 所需凭据键组（censys 为双键）。
var verifyCredKeys = map[string][]string{
	"fofa_key":          {"fofa_key"},
	"hunter_key":        {"hunter_key"},
	"quake_token":       {"quake_token"},
	"zoomeye_key":       {"zoomeye_key"},
	"censys":            {"censys_id", "censys_secret"},
	"shodan_key":        {"shodan_key"},
	"certspotter_token": {"certspotter_token"},
	"chinaz_key":        {"chinaz_key"},
	"intelx_key":        {"intelx_key"},
	"urlscan_key":       {"urlscan_key"},
	"securitytrails_key": {"securitytrails_key"},
	"github_token":      {"github_token"},
	"virustotal_key":    {"virustotal_key"},
}

// toolStatusItem 单个工具的前端展示状态。
type toolStatusItem struct {
	Name       string     `json:"name"`
	Label      string     `json:"label"`
	Kind       string     `json:"kind"`
	Note       string     `json:"note,omitempty"`
	Setting    string     `json:"setting"`               // settings 键
	Value      string     `json:"value"`                 // 当前配置值（路径/命令）
	Installed  bool       `json:"installed"`             // 已下载安装（本程序目录）
	InPath     bool       `json:"in_path,omitempty"`     // 真实检测：PATH 命中且身份校验通过（扫描链路可直接使用）
	DetectPath string     `json:"detect_path,omitempty"` // 检测命中的可执行文件路径
	DetectVer  string     `json:"detect_ver,omitempty"`  // 检测到的版本
	InstPath   string     `json:"inst_path,omitempty"`   // 安装产物路径
	Enabled    bool       `json:"enabled"`               // 已启用（settings 指向安装产物）
	Job        *tools.Job `json:"job,omitempty"`         // 下载任务状态
}

// handleToolList GET /api/tools —— 工具目录 + 安装/启用状态 + 下载任务。
func (s *Server) handleToolList(w http.ResponseWriter, r *http.Request) {
	if s.Tools == nil {
		writeErr(w, 500, "工具管理不可用（安装目录创建失败）")
		return
	}
	jobs := s.Tools.Snapshot()
	items := make([]*toolStatusItem, 0, len(tools.Catalog))
	for _, spec := range tools.Catalog {
		it := &toolStatusItem{
			Name:    spec.Name,
			Label:   spec.Label,
			Kind:    spec.Kind,
			Note:    spec.Note,
			Setting: toolSettingsKeys[spec.Name],
			Value:   s.settingValue(toolSettingsKeys[spec.Name]),
		}
		// 真实可用性检测（P43）：此前 in_path 是按 GOOS 硬编码的「镜像应预装」标记，
		// 工具实际缺失/不可执行时页面仍显示已安装，误导用户。改为 tools.DetectTool
		// 的 PATH 探测 + 身份校验，如实反映容器/宿主的当前状态（带进程级缓存）。
		d := tools.DetectTool(spec.Name)
		it.InPath = d.Found
		it.DetectPath = d.Path
		it.DetectVer = d.Version
		if p := s.Tools.InstalledPath(spec); p != "" {
			it.Installed = true
			it.InstPath = p
			// 启用判定：settings 值为空（未配置）时视为已启用，扫描会自动使用该工具；
			// 显式配置时只有指向安装产物（或其 python 命令）才算经本页启用。
			if it.Value == "" {
				it.Enabled = true
			} else if spec.Kind == tools.KindPython {
				it.Enabled = strings.Contains(it.Value, p)
			} else {
				it.Enabled = strings.EqualFold(strings.TrimSpace(it.Value), p)
			}
		}
		if j, ok := jobs[spec.Name]; ok {
			jc := j
			it.Job = &jc
		}
		items = append(items, it)
	}
	writeJSON(w, 200, map[string]any{"items": items, "dir": s.Tools.Dir()})
}

// handleToolDownload POST /api/tools/download/{name} —— 启动后台下载安装。
func (s *Server) handleToolDownload(w http.ResponseWriter, r *http.Request) {
	if s.Tools == nil {
		writeErr(w, 500, "工具管理不可用（安装目录创建失败）")
		return
	}
	name := r.PathValue("name")
	if err := s.Tools.Start(name); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleToolStatus GET /api/tools/status —— 全部下载任务状态快照。
func (s *Server) handleToolStatus(w http.ResponseWriter, r *http.Request) {
	if s.Tools == nil {
		writeErr(w, 500, "工具管理不可用（安装目录创建失败）")
		return
	}
	writeJSON(w, 200, s.Tools.Snapshot())
}

// handleToolEnable POST /api/tools/{name}/enable —— 把安装产物写入 settings 完成启用。
// OneForAll 写入 "<python3> <oneforall.py>" 命令形态（Linux 优先 python3，Windows 优先 python）；
// 其余写入可执行文件绝对路径。请求体可带 {"python":"py"} 指定 Python 启动器。
func (s *Server) handleToolEnable(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	spec, ok := tools.GetSpec(name)
	if !ok {
		writeErr(w, 404, "未知工具: "+name)
		return
	}
	if s.Tools == nil {
		writeErr(w, 500, "工具管理不可用（安装目录创建失败）")
		return
	}
	key, ok := toolSettingsKeys[name]
	if !ok {
		writeErr(w, 400, "该工具不支持启用配置")
		return
	}
	path := s.Tools.InstalledPath(spec)
	if path == "" {
		writeErr(w, 400, "该工具尚未安装，请先下载安装")
		return
	}
	var body struct {
		Python string `json:"python"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	value := path
	if spec.Kind == tools.KindPython {
		py := strings.TrimSpace(body.Python)
		if py == "" {
			py = defaultPythonLauncher() // 容器/Linux 为 python3，Windows 为 python
		}
		value = py + " " + path
		if strings.ContainsAny(value, " \t") {
			// v6.16.0: quote both segments when spaces are involved - the reader
			// (collect.ResolveToolPath) now parses quote-aware, so
			// "C:\Program Files\python.exe" "C:\...\oneforall.py" resolves correctly.
			value = "\"" + py + "\" \"" + path + "\""
		}
	}
	if err := s.Store.SetSetting(key, value); err != nil {
		writeErr(w, 500, "写入配置失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "key": key, "value": value})
}

// handleToolDetect POST /api/tools/detect/{name} —— 立即重新检测单个工具的
// 真实可用性（PATH 探测 + 身份校验），返回 DetectResult 供前端 toast 展示。
// 设置页「检测」按钮用；列表页的 in_path 来自同口径的缓存探测。
func (s *Server) handleToolDetect(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	// v6.6.1：强制绕过进程级缓存重新探测——原实现直接命中缓存（含失败结论），
	// 用户装好工具后点「检测」永远返回旧的「未找到」，直到重启进程。
	writeJSON(w, 200, tools.DetectToolForce(name))
}

// handleVerifyKey POST /api/settings/verify —— 在线验证平台 key。
// 请求体 {"name":"fofa_key","keys":{"fofa_key":"..."}}；keys 可省略（用已保存值），
// 前端在保存后验证，也可直接传当前输入值验证。空 key 时验证器返回「未填写」提示。
func (s *Server) handleVerifyKey(w http.ResponseWriter, r *http.Request) {
	var p struct {
		Name string            `json:"name"`
		Keys map[string]string `json:"keys"`
	}
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	name := strings.TrimSpace(p.Name)
	credKeys, ok := verifyCredKeys[name]
	if !ok {
		writeErr(w, 400, "该平台不支持 key 验证: "+name)
		return
	}
	vals := map[string]string{}
	for _, k := range credKeys {
		v := strings.TrimSpace(p.Keys[k])
		if v == "" {
			v = s.settingValue(k)
		}
		vals[k] = v
	}
	writeJSON(w, 200, tools.CheckKey(r.Context(), name, vals))
}

// settingValue 读单个设置值（出错按空处理）。
func (s *Server) settingValue(key string) string {
	v, _ := s.Store.GetSetting(key)
	return v
}

// defaultPythonLauncher 按平台返回默认 Python 启动器：
// Windows 惯例为 python；Linux/容器镜像内置的是 python3（无 python 别名）。
func defaultPythonLauncher() string {
	if runtime.GOOS == "windows" {
		return "python"
	}
	return "python3"
}
