// api_entity.go —— 同主体其他主域发现（v6.18.0）。
// 红线：候选只落 candidate_roots 待人工确认；确认才追加进 targets_raw（走
// engine.NormalizeTargets 归一化，自动享受同根域吸收）。绝不自动解析/探测。

package web

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"zichan/internal/collect"
	"zichan/internal/engine"
	"zichan/internal/model"
	"zichan/internal/notify"
	"zichan/internal/store"
)

// isDomainLike 粗筛：含点且非 IP（纯 IP 目标不参与主体发现）。
func isDomainLike(t string) bool {
	return strings.Contains(t, ".") && net.ParseIP(t) == nil
}

// handleEntityDiscover POST /api/projects/{id}/entity-discover
func (s *Server) handleEntityDiscover(w http.ResponseWriter, r *http.Request) {
	if s.settingValue("entity_discovery_enabled") != "1" {
		writeErr(w, 400, "主体发现未启用（设置页开启「主体发现开关」后使用）")
		return
	}
	p, err := s.Store.GetProject(pathID(r))
	if writeStoreErr(w, err) {
		return
	}
	var roots []string
	seenRoot := map[string]bool{}
	for _, line := range strings.Split(p.TargetsRaw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || seenRoot[t] || !isDomainLike(t) {
			continue // 纯 IP / 异形目标不参与主体发现
		}
		seenRoot[t] = true
		roots = append(roots, t)
	}
	added := 0
	for _, root := range roots {
		// 根域资产的 extra（dns.mx/ns、san）——只读已有数据。
		merged := map[string][]string{}
		assets, _, err := s.Store.ListAssets(p.ID, root, "", "", "", false, 50, 0)
		if err == nil {
			for _, a := range assets {
				if a.Host != root && a.Root != root {
					continue
				}
				for k, v := range collect.ParseEntityExtras(a.Extra) {
					merged[k] = append(merged[k], v...)
				}
			}
		}
		for _, c := range collect.DiscoverEntityCandidates(r.Context(), root, merged) {
			isNew, err := s.Store.AddCandidate(p.ID, c.Root, c.Source, c.Confidence)
			if err != nil || !isNew {
				continue
			}
			added++
			// 新候选记 new_root 事件（1 天同键去重；确认/拒绝后不再重复推）。
			key := store.EventAssetKey(c.Root, "", 0)
			if !s.Store.HasRecentEventWithin(p.ID, "new_root", key, 1) {
				detail := "同主体候选主域 [" + c.Source + "/" + c.Confidence + "] " + c.Root + "（待人工确认，确认前不参与扫描）"
				_ = s.Store.InsertEvent(&model.AssetEvent{ProjectID: p.ID, Type: "new_root", AssetKey: key,
					Host: c.Root, Detail: detail})
				notify.Publish(notify.KindEvent, p.Name, "主体候选 "+detail)
			}
		}
	}
	list, _ := s.Store.ListCandidates(p.ID)
	if list == nil {
		list = []store.CandidateRoot{}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "added": added, "items": list})
}

// handleCandidateList GET /api/projects/{id}/candidates
func (s *Server) handleCandidateList(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListCandidates(pathID(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []store.CandidateRoot{}
	}
	writeJSON(w, 200, map[string]any{"items": list})
}

// handleCandidateConfirm POST /api/projects/{id}/candidates/{cid}/confirm
// 确认：候选 root 追加进 targets_raw（engine.NormalizeTargets 归一化 + 去重）。
func (s *Server) handleCandidateConfirm(w http.ResponseWriter, r *http.Request) {
	s.candidateAct(w, r, "confirmed")
}

// handleCandidateReject POST /api/projects/{id}/candidates/{cid}/reject
func (s *Server) handleCandidateReject(w http.ResponseWriter, r *http.Request) {
	s.candidateAct(w, r, "rejected")
}

func (s *Server) candidateAct(w http.ResponseWriter, r *http.Request, status string) {
	cid, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "候选 id 不合法")
		return
	}
	pid := pathID(r)
	root, curStatus, err := s.Store.CandidateRootByID(pid, cid)
	if err != nil {
		writeErr(w, 404, "候选不存在")
		return
	}
	if curStatus != "pending" {
		writeErr(w, 400, "候选已处理（当前状态 "+curStatus+"）")
		return
	}
	if err := s.Store.SetCandidateStatus(pid, cid, status); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	targetsRaw := ""
	if status == "confirmed" {
		p, err := s.Store.GetProject(pid)
		if writeStoreErr(w, err) {
			return
		}
		// 归一化 + 去重（复用项目创建/更新同一清洗链路，自动享受同根域吸收）。
		var lines []string
		for _, line := range strings.Split(p.TargetsRaw, "\n") {
			if t := strings.TrimSpace(line); t != "" {
				lines = append(lines, t)
			}
		}
		lines = append(lines, root)
		p.TargetsRaw = strings.Join(engine.NormalizeTargets(lines), "\n")
		if err := s.Store.UpdateProject(p); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		targetsRaw = p.TargetsRaw
	}
	writeJSON(w, 200, map[string]any{"ok": true, "status": status, "root": root, "targets_raw": targetsRaw})
}
