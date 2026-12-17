package collect

// techdetect.go — HTTP 技术栈指纹（v6.7.0）：基于响应头 / 响应体特征的内置规则表，
// 无外部依赖。规则刻意保守（命中特征词才报），避免误报。检测结果写入 assets.tech
//（逗号分隔），前端资产表/详情弹窗展示。

import (
	"net/http"
	"strings"
)

// techRule 单条指纹规则：name + 命中特征（headers / body / title 三类二选一以上）。
type techRule struct {
	Name    string
	Headers []string // 响应头特征（小写 contains，格式 "key:value" 或 "key:" 前缀匹配）
	Body    []string // 响应体特征（大小写不敏感 contains）
	Title   []string // 标题特征（大小写不敏感 contains）
}

// techRules 内置规则表（~45 条，覆盖常见 Web 服务器 / 框架 / CMS / 中间件 / 管理平台）。
var techRules = []techRule{
	{Name: "Nginx", Headers: []string{"server:nginx"}},
	{Name: "Apache", Headers: []string{"server:apache"}},
	{Name: "IIS", Headers: []string{"server:microsoft-iis"}},
	{Name: "LiteSpeed", Headers: []string{"server:litespeed"}},
	{Name: "Caddy", Headers: []string{"server:caddy"}},
	{Name: "Tomcat", Headers: []string{"server:tomcat", "server:coyote"}},
	{Name: "Jetty", Headers: []string{"server:jetty"}},
	{Name: "Weblogic", Headers: []string{"server:weblogic"}},
	{Name: "JBoss", Headers: []string{"server:jboss", "x-powered-by:jboss"}},
	{Name: "Undertow", Headers: []string{"x-powered-by:undertow"}},
	{Name: "Kestrel", Headers: []string{"server:kestrel"}},
	{Name: "Express", Headers: []string{"x-powered-by:express"}},
	{Name: "PHP", Headers: []string{"x-powered-by:php"}},
	{Name: "ASP.NET", Headers: []string{"x-powered-by:asp.net", "x-aspnet-version:"}},
	{Name: "Vue", Body: []string{"data-v-", "/vue.min.js", "vue.runtime"}},
	{Name: "React", Body: []string{"data-reactroot", "/react.min.js", "__NEXT_DATA__"}},
	{Name: "Next.js", Body: []string{"__NEXT_DATA__", "/_next/static"}},
	{Name: "Nuxt", Body: []string{"__NUXT__", "/_nuxt/"}},
	{Name: "Angular", Body: []string{"ng-version", "angular.min.js"}},
	{Name: "jQuery", Body: []string{"jquery.min.js", "jquery-3.", "jquery-2."}},
	{Name: "Bootstrap", Body: []string{"bootstrap.min.css", "bootstrap.bundle"}},
	{Name: "Layui", Body: []string{"layui.js", "layui.css"}},
	{Name: "Element UI", Body: []string{"element-ui", "el-button"}},
	{Name: "WordPress", Body: []string{"wp-content", "wp-includes"}},
	{Name: "Drupal", Body: []string{"drupal.js", "drupal-settings-json", "sites/default/files"}},
	{Name: "Joomla", Body: []string{"/media/jui/", "joomla!"}},
	{Name: "ThinkPHP", Body: []string{"thinkphp", "/static/index/js/common"}, Headers: []string{"x-powered-by:thinkphp"}},
	{Name: "Dedecms", Body: []string{"dedecms", "/templets/default/"}},
	{Name: "EmpireCMS", Body: []string{"empirecms", "e/data"}},
	{Name: "Spring Boot", Headers: []string{"x-application-context:"}},
	{Name: "Shiro", Headers: []string{"set-cookie:rememberme="}},
	{Name: "Struts2", Body: []string{"struts.action", "/struts/"}},
	{Name: "Jenkins", Body: []string{"jenkins-instance-identity", "scriptabble"}, Title: []string{"jenkins"}},
	{Name: "GitLab", Body: []string{"gitlab", "gitlab-logo"}, Title: []string{"gitlab"}},
	{Name: "Grafana", Body: []string{"grafana", "grafana-boot-data"}, Title: []string{"grafana"}},
	{Name: "Kibana", Body: []string{"kibana", "kbn-name"}},
	{Name: "Nacos", Body: []string{"nacos", "console-ui"}},
	{Name: "Harbor", Body: []string{"harbor", "harbor-app"}},
	{Name: "MinIO", Headers: []string{"x-minio-deployment-id:"}},
	{Name: "phpMyAdmin", Body: []string{"phpmyadmin", "pma_absolute_uri"}},
	{Name: "Adminer", Body: []string{"adminer"}},
	{Name: "Elasticsearch", Body: []string{"cluster_name", "lucene_version"}},
	{Name: "Prometheus", Body: []string{"prometheus", "graph&lt;"}, Title: []string{"prometheus"}},
	{Name: "Consul", Body: []string{"consul", "consul-ui"}},
	{Name: "RabbitMQ", Body: []string{"rabbitmq", "rabbitmq-management"}},
	{Name: "Swagger", Body: []string{"swagger-ui", "swagger.json", "api-docs"}},
	{Name: "WSO2", Body: []string{"wso2"}},
}

// DetectTech 根据响应头 / 响应体 / 标题识别技术栈，返回逗号分隔的名称串（无命中为空）。
// headers 为 http.Header；body 建议传响应体前 128KB（与探测读取上限一致）。
func DetectTech(headers http.Header, body []byte, title string) string {
	if len(techRules) == 0 {
		return ""
	}
	hdr := make([]string, 0, 8)
	for k, vs := range headers {
		lk := strings.ToLower(k)
		for _, v := range vs {
			hdr = append(hdr, lk+":"+strings.ToLower(v))
		}
	}
	lb := strings.ToLower(string(body))
	lt := strings.ToLower(title)
	var hits []string
	seen := map[string]bool{}
	for _, r := range techRules {
		matched := false
		for _, h := range r.Headers {
			for _, line := range hdr {
				if strings.Contains(line, h) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			for _, b := range r.Body {
				if strings.Contains(lb, b) {
					matched = true
					break
				}
			}
		}
		if !matched {
			for _, t := range r.Title {
				if strings.Contains(lt, t) {
					matched = true
					break
				}
			}
		}
		if matched && !seen[r.Name] {
			seen[r.Name] = true
			hits = append(hits, r.Name)
		}
	}
	return strings.Join(hits, ",")
}
