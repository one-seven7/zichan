package collect

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestExtRuleHit(t *testing.T) {
	var on = true
	r := extRule{ID: "t1", Name: "测试规则", Risk: "high",
		Assert: struct {
			Status []int    `json:"status"`
			Body   []string `json:"body"`
			Header []string `json:"header"`
		}{Status: []int{200}, Body: []string{"_links"}}}
	h := http.Header{}

	if !extRuleHit(r, 200, []byte(`{"_links":{"self":"x"}}`), h) {
		t.Fatal("200+特征词应命中")
	}
	if extRuleHit(r, 403, []byte(`{"_links":1}`), h) {
		t.Fatal("403 硬排除失败")
	}
	if extRuleHit(r, 404, []byte(`_links`), h) {
		t.Fatal("404 硬排除失败")
	}
	if extRuleHit(r, 200, []byte(`normal page _link`), h) {
		t.Fatal("特征词不完整不应命中（_links 需完整包含）")
	}
	if extRuleHit(r, 500, []byte(`_links`), h) {
		t.Fatal("500 不应命中")
	}
	_ = on
	_ = strings.TrimSpace("")
}

func TestExtRuleRegexAndHeader(t *testing.T) {
	r := extRule{ID: "t2", Name: "正则规则",
		Assert: struct {
			Status []int    `json:"status"`
			Body   []string `json:"body"`
			Header []string `json:"header"`
		}{Status: []int{200}, Body: []string{"/Server: nginx/"}, Header: []string{"X-Powered=php"}}}
	h := http.Header{}
	h.Set("X-Powered", "PHP/8.1")
	if !extRuleHit(r, 200, []byte("Server: nginx/1.2"), h) {
		t.Fatal("正则+头断言应命中")
	}
	if extRuleHit(r, 200, []byte("Server: apache"), h) {
		t.Fatal("正则不匹配不应命中")
	}
	h2 := http.Header{}
	if extRuleHit(r, 200, []byte("Server: nginx"), h2) {
		t.Fatal("头断言缺失不应命中")
	}
}

func TestLoadExposureRules(t *testing.T) {
	// 文件缺失 → nil（回退内置）
	if got := LoadExposureRules(t.TempDir()+"/nope.json", Options{}); got != nil {
		t.Fatal("缺失文件应回退 nil")
	}
	// 非法 JSON → nil
	dir := t.TempDir()
	p := dir + "/rules.json"
	_ = osWriteFileHelper(p, []byte("{invalid"))
	if got := LoadExposureRules(p, Options{}); got != nil {
		t.Fatal("非法 JSON 应回退 nil")
	}
	// 合法 JSON：enabled=false 与无 paths 跳过；缺省 risk=medium
	_ = osWriteFileHelper(p, []byte(`[
		{"id":"a","paths":["/x"],"enabled":false},
		{"id":"b","paths":[]},
		{"id":"c","paths":["/y"]}
	]`))
	got := LoadExposureRules(p, Options{})
	if len(got) != 1 || got[0].ID != "c" || got[0].Risk != "medium" {
		t.Fatalf("过滤/缺省处理不符: %+v", got)
	}
}

func TestDefaultRulesJSONValid(t *testing.T) {
	var rules []map[string]any
	if err := jsonUnmarshalHelper([]byte(DefaultRulesJSON), &rules); err != nil {
		t.Fatalf("内置模板 JSON 不合法: %v", err)
	}
	if len(rules) < 30 {
		t.Fatalf("内置模板规则数过少: %d", len(rules))
	}
	// 403/404 不得出现在任何 status 断言中
	for _, m := range rules {
		a, _ := m["assert"].(map[string]any)
		st, _ := a["status"].([]any)
		for _, v := range st {
			f, _ := v.(float64)
			if f == 403 || f == 404 {
				t.Fatalf("模板含 403/404 断言: %v", m["id"])
			}
		}
	}
}

func TestDefaultRulesSemantics(t *testing.T) {
	// 内置翻译语义必须与旧 Go 规则一致：200 + 特征词大小写不敏感包含
	var rules []extRule
	if err := jsonUnmarshalHelper([]byte(DefaultRulesJSON), &rules); err != nil {
		t.Fatal(err)
	}
	for _, er := range rules {
		if er.Method != "" && er.Method != "GET" {
			t.Fatalf("模板方法应缺省 GET: %v", er.ID)
		}
	}
	// actuator 语义对照：旧规则 {"/actuator","_links","Spring Boot Actuator"}
	for _, er := range rules {
		if er.ID == "actuator" {
			if len(er.Paths) != 1 || er.Paths[0] != "/actuator" || len(er.Assert.Body) != 1 || er.Assert.Body[0] != "_links" {
				t.Fatalf("actuator 翻译不符: %+v", er)
			}
			return
		}
	}
	t.Fatal("模板缺少 actuator 规则")
}

func osWriteFileHelper(path string, b []byte) error {
	return os.WriteFile(path, b, 0o644)
}

func jsonUnmarshalHelper(b []byte, v any) error {
	return json.Unmarshal(b, v)
}
