package store

import (
	"path/filepath"
	"testing"

	"zichan/internal/model"
)

// asset_tech_test.go —— 组件反查单测（v6.18.0 批次 B2）：回填 / upsert 同步 / 聚合形态。

func TestAssetTechBackfillAndQuery(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.CreateProject(&model.Project{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	projs, _ := st.ListProjects()
	if len(projs) == 0 {
		t.Fatal("no project")
	}
	pid := projs[0].ID
	assets := []*model.Asset{
		{ProjectID: pid, Host: "a.example.com", IP: "1.1.1.1", Port: 80, Service: "http", Tech: "nginx,php"},
		{ProjectID: pid, Host: "b.example.com", IP: "1.1.1.2", Port: 443, Service: "https", Tech: "nginx"},
		{ProjectID: pid, Host: "c.example.com", IP: "1.1.1.3", Port: 0, Service: ""},
	}
	if _, err := st.UpsertAssetsBatch(assets); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListTechs(pid)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("want 2 techs (nginx,php), got %v", rows)
	}
	if rows[0].Tech != "nginx" || rows[0].Count != 2 {
		t.Fatalf("nginx count wrong: %+v", rows[0])
	}
	// 过滤：tech=nginx 应只返回 2 行
	got, total, err := st.ListAssets(pid, "", "", "", "nginx", true, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(got) != 2 {
		t.Fatalf("tech filter: total=%d len=%d, want 2/2", total, len(got))
	}
	// 清空某资产 tech 后同步：php 行消失
	assets[0].Tech = "nginx"
	if _, err := st.UpsertAssetsBatch(assets[:1]); err != nil {
		t.Fatal(err)
	}
	rows2, _ := st.ListTechs(pid)
	for _, r := range rows2 {
		if r.Tech == "php" {
			t.Fatal("php row should be gone after tech cleared")
		}
	}
}

// TestTechPreservedOnConflict 同键二轮 upsert（Tech 为空）不得清空既有 tech。
func TestTechPreservedOnConflict(t *testing.T) {
	st, err := Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	key := func() []*model.Asset {
		return []*model.Asset{{ProjectID: "p1", Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Service: "http"}}
	}
	a1 := key()[0]
	a1.Tech = "nginx"
	if _, err := st.UpsertAssetsBatch([]*model.Asset{a1}); err != nil {
		t.Fatal(err)
	}
	// 直接确认第一轮落库
	rows, _, _ := st.ListAssets("p1", "", "", "", "", true, 10, 0)
	if len(rows) != 1 || rows[0].Tech != "nginx" {
		t.Fatalf("round1: len=%d tech=%q", len(rows), rows[0].Tech)
	}
	if _, err := st.UpsertAssetsBatch(key()); err != nil {
		t.Fatal(err)
	}
	rows2, _, _ := st.ListAssets("p1", "", "", "", "", true, 10, 0)
	if len(rows2) != 1 {
		t.Fatalf("round2: rows=%d", len(rows2))
	}
	if rows2[0].Tech != "nginx" {
		t.Fatalf("round2: tech wiped to %q (CASE preservation failed)", rows2[0].Tech)
	}
	// 同步验证：upsert 后 asset_tech 应有 nginx 行
	techs, err := st.ListTechs("p1")
	if err != nil {
		t.Fatal(err)
	}
	if len(techs) != 1 || techs[0].Tech != "nginx" {
		t.Fatalf("techs = %+v", techs)
	}
}
