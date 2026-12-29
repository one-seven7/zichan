package collect

// exprule.go —— 暴露面规则库外置（v6.18.0）：data/rules/exposure.json
// （JSON 数组，格式见 DefaultRulesJSON 模板）。热加载：每次扫描调用即重读文件，
// 设置页保存后下一轮扫描即生效，无需重启。
// 兼容策略：文件缺失 → 回退内置 Go 规则（exposure.go exposurePaths，历史语义不变）；
// 解析失败 → 回退内置 + Logf 告警。403/404 硬排除，宁漏勿误报。

import (
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"strings"
)

// extRule 外置规则（审计方案第 3 项字段：id/name/risk/paths/method/assert/enabled，
// tech 字段留待组件反查批次联动，本批次不解析）。
type extRule struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Risk   string   `json:"risk"`
	Paths  []string `json:"paths"`
	Method string   `json:"method"`
	Assert struct {
		Status []int    `json:"status"`
		Body   []string `json:"body"`
		Header []string `json:"header"`
	} `json:"assert"`
	Enabled *bool `json:"enabled"`
}

// ruleName 展示用规则名（name 优先，缺省回退 id）。
func (r extRule) ruleName() string {
	if r.Name != "" {
		return r.Name
	}
	return r.ID
}

// extRuleHit 断言判定：状态码（缺省 [200]）+ 正文针（大小写不敏感包含；
// /re/ 形态为正则）+ 响应头针（k=v，值包含）。403/404 硬排除——无论断言
// 怎么写都不算命中（软 404/鉴权页误报的主要来源）。
func extRuleHit(r extRule, status int, body []byte, header http.Header) bool {
	if status == http.StatusForbidden || status == http.StatusNotFound {
		return false
	}
	want := r.Assert.Status
	if len(want) == 0 {
		want = []int{http.StatusOK}
	}
	stOK := false
	for _, s := range want {
		if status == s {
			stOK = true
			break
		}
	}
	if !stOK {
		return false
	}
	low := strings.ToLower(string(body))
	for _, nd := range r.Assert.Body {
		if nd == "" {
			continue
		}
		if len(nd) > 2 && strings.HasPrefix(nd, "/") && strings.HasSuffix(nd, "/") {
			re, err := regexp.Compile(nd[1 : len(nd)-1])
			if err != nil || !re.Match(body) {
				return false
			}
			continue
		}
		if !strings.Contains(low, strings.ToLower(nd)) {
			return false
		}
	}
	for _, h := range r.Assert.Header {
		k, v, found := strings.Cut(h, "=")
		if !found {
			continue
		}
		if !strings.Contains(strings.ToLower(header.Get(strings.TrimSpace(k))), strings.ToLower(strings.TrimSpace(v))) {
			return false
		}
	}
	return true
}

// LoadExposureRules 加载外置规则库。path 为空或文件不存在 → nil（调用方回退
// 内置规则）；解析失败 → nil + Logf。enabled=false 与无 paths 的规则跳过。
func LoadExposureRules(path string, opt Options) []extRule {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			opt.Logf("[exprule] 规则库读取失败: %v", err)
		}
		return nil
	}
	var rules []extRule
	if err := json.Unmarshal(b, &rules); err != nil {
		opt.Logf("[exprule] 规则库 JSON 解析失败（回退内置规则）: %v", err)
		return nil
	}
	out := make([]extRule, 0, len(rules))
	for _, r := range rules {
		if r.Enabled != nil && !*r.Enabled {
			continue
		}
		if len(r.Paths) == 0 {
			continue
		}
		if r.Risk == "" {
			r.Risk = "medium"
		}
		out = append(out, r)
	}
	return out
}

// DefaultRulesJSON 内置模板：既有 Go 规则 1:1 翻译 + 审计建议的高频未授权面
// （断言从严：403/404 硬排除、正文针锚定路径特征）。供 /api/rules/exposure
// 在规则文件缺失时作为模板下发，用户保存后生效。
const DefaultRulesJSON = `[
 {"id":"actuator","name":"Spring Boot Actuator","risk":"high","paths":["/actuator"],"assert":{"status":[200],"body":["_links"]}},
 {"id":"actuator-env","name":"Actuator env 配置泄露","risk":"high","paths":["/actuator/env"],"assert":{"status":[200],"body":["propertySources"]}},
 {"id":"actuator-heapdump","name":"Actuator heapdump","risk":"high","paths":["/actuator/heapdump"],"assert":{"status":[200],"body":["JAVA PROFILE","HPROF"]}},
 {"id":"druid","name":"Druid 监控未授权","risk":"high","paths":["/druid/index.html"],"assert":{"status":[200],"body":["druid stat"]}},
 {"id":"git-head","name":".git 目录暴露","risk":"high","paths":["/.git/HEAD"],"assert":{"status":[200],"body":["ref: refs/"]}},
 {"id":"env-file","name":".env 配置泄露","risk":"high","paths":["/.env"],"assert":{"status":[200],"body":["APP_KEY=","DB_","DATABASE_URL"]}},
 {"id":"webinf","name":"WEB-INF web.xml 泄露","risk":"high","paths":["/WEB-INF/web.xml"],"assert":{"status":[200],"body":["<web-app"]}},
 {"id":"nacos","name":"Nacos 控制台","risk":"high","paths":["/nacos/","/nacos/v1/cs/configs"],"assert":{"status":[200],"body":["nacos"]}},
 {"id":"eureka","name":"Eureka 控制台","risk":"high","paths":["/eureka/apps"],"assert":{"status":[200],"body":["<applications"]}},
 {"id":"apollo","name":"Apollo 配置中心","risk":"high","paths":["/apollo/"],"assert":{"status":[200],"body":["apollo"]}},
 {"id":"swagger-ui","name":"Swagger API 文档","risk":"medium","paths":["/swagger-ui.html","/swagger/index.html","/doc.html"],"assert":{"status":[200],"body":["swagger","knife4j"]}},
 {"id":"server-status","name":"Apache server-status","risk":"medium","paths":["/server-status"],"assert":{"status":[200],"body":["serverversion"]}},
 {"id":"phpinfo","name":"phpinfo 页面","risk":"high","paths":["/phpinfo.php"],"assert":{"status":[200],"body":["phpinfo()"]}},
 {"id":"tomcat-manager","name":"Tomcat Manager","risk":"high","paths":["/manager/html"],"assert":{"status":[200],"body":["tomcat web application manager"]}},
 {"id":"jmx-console","name":"JBoss JMX 控制台","risk":"high","paths":["/jmx-console/"],"assert":{"status":[200],"body":["jboss"]}},
 {"id":"weblogic","name":"WebLogic 控制台","risk":"high","paths":["/console/login/LoginForm.jsp"],"assert":{"status":[200],"body":["weblogic"]}},
 {"id":"pprof","name":"Go pprof 调试接口","risk":"medium","paths":["/debug/pprof"],"assert":{"status":[200],"body":["types of profiles"]}},
 {"id":"k8s-pods","name":"K8s API 未授权","risk":"high","paths":["/api/v1/pods"],"assert":{"status":[200],"body":["podlist"]}},
 {"id":"k8s-version","name":"K8s API 版本接口","risk":"medium","paths":["/version"],"assert":{"status":[200],"body":["gitVersion"]}},
 {"id":"es-cat","name":"Elasticsearch 未授权","risk":"high","paths":["/_cat/indices"],"assert":{"status":[200],"body":["health status"]}},
 {"id":"docker-api","name":"Docker API 未授权","risk":"high","paths":["/version"],"assert":{"status":[200],"body":["ApiVersion","MinAPIVersion"]}},
 {"id":"portainer","name":"Portainer 控制台","risk":"medium","paths":["/#!/init","/api/status"],"assert":{"status":[200]}},
 {"id":"grafana","name":"Grafana 控制台","risk":"medium","paths":["/login"],"assert":{"status":[200],"body":["grafana"]}},
 {"id":"kibana","name":"Kibana 控制台","risk":"medium","paths":["/app/kibana"],"assert":{"status":[200],"body":["kibana"]}},
 {"id":"jenkins-script","name":"Jenkins Groovy 脚本接口","risk":"high","paths":["/script"],"assert":{"status":[200],"body":["jenkins","hudson"]}},
 {"id":"harbor","name":"Harbor 镜像仓库","risk":"medium","paths":["/api/v2.0/systeminfo"],"assert":{"status":[200],"body":["harbor"]}},
 {"id":"rabbitmq-mgmt","name":"RabbitMQ 管理台","risk":"medium","paths":["/api/overview"],"assert":{"status":[200],"body":["rabbitmq","management_version"]}},
 {"id":"xxljob","name":"xxl-job 调度中心","risk":"high","paths":["/xxl-job-admin/"],"assert":{"status":[200],"body":["xxl-job"]}},
 {"id":"dirlist","name":"目录列表开启","risk":"medium","paths":["/"],"assert":{"status":[200],"body":["<title>Index of /","Directory listing for"]}},
 {"id":"phpmyadmin","name":"phpMyAdmin 控制台","risk":"high","paths":["/phpmyadmin/"],"assert":{"status":[200],"body":["phpmyadmin"]}},
 {"id":"adminer","name":"Adminer 数据库管理","risk":"high","paths":["/adminer.php"],"assert":{"status":[200],"body":["adminer"]}}
]`
