package store

// asset_tech_regression_test.go —— v6.18.0 批次B 遗留回归：真实扫描两轮后
// /api/techs 为空。链路还原：带 tech 入库 → 同键空 tech 二次 upsert（扫描
// 产物天然无 tech）→ upsert CASE 必须保留旧值，syncAssetTechByKeys 从库回读
// 重建关联表 → ListTechs 必须可见。

import (
	"testing"

	"zichan/internal/model"
)

func TestTechPreservedThroughRescanChain(t *testing.T) {
	st, err := Open(t.TempDir() + "/tech-chain.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := st

	first := []*model.Asset{{
		ProjectID: "p1", Root: "example.com", Host: "www.example.com",
		IP: "1.2.3.4", Port: 443, Service: "https", Scheme: "https",
		Title: "T", Source: "httpx", Tech: "nginx,PHP",
	}}
	if _, err := s.UpsertAssetsBatch(first); err != nil {
		t.Fatal(err)
	}
	techs, err := s.ListTechs("p1")
	if err != nil {
		t.Fatal(err)
	}
	if len(techs) != 2 || techs[0].Tech != "nginx" && techs[0].Tech != "PHP" {
		t.Fatalf("首轮 ListTechs = %+v, want nginx+PHP", techs)
	}

	// 第二轮：同键、Tech 为空（扫描产物不带指纹）——CASE 必须保留旧值，
	// 同步重建后关联表不得清空。
	second := []*model.Asset{{
		ProjectID: "p1", Root: "example.com", Host: "www.example.com",
		IP: "1.2.3.4", Port: 443, Service: "https", Scheme: "https",
		Title: "T", Source: "httpx",
	}}
	if _, err := s.UpsertAssetsBatch(second); err != nil {
		t.Fatal(err)
	}
	techs, err = s.ListTechs("p1")
	if err != nil {
		t.Fatal(err)
	}
	if len(techs) != 2 {
		t.Fatalf("二轮（空 tech 重扫）ListTechs = %+v, want nginx+PHP 保留", techs)
	}
	// assets.tech 列本身也必须保留
	var got string
	if err := s.db.QueryRow(`SELECT tech FROM assets WHERE project_id='p1' AND host='www.example.com'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "nginx,PHP" {
		t.Fatalf("assets.tech = %q, want nginx,PHP", got)
	}
}
