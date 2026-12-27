package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
	"github.com/cedar2025/xboard-node/internal/logstore"
)

type logDeployment struct {
	managed, configOK, receiptOK bool
	path, state, version         string
	pid                          int
	instances                    []*config.Config
	disabled                     bool
}

// Do not invoke installedDeployment's health probe, normalization that
// creates directories, or any panel client from a log reader.
func observeDeployment() logDeployment {
	d := logDeployment{path: defaultConfigPath, state: "unknown"}
	manager, err := detectServiceManager()
	if err != nil {
		return d
	}
	d.managed = true
	d.state = serviceState()
	if d.state == "active" {
		if _, pid, e := bindingServiceLocation(manager, d.state); e == nil {
			d.pid = int(pid)
		}
	}
	for _, path := range []string{defaultConfigPath, defaultCredentialsPath} {
		st, e := os.Lstat(path)
		if errors.Is(e, os.ErrNotExist) && path == defaultCredentialsPath {
			continue
		}
		if e != nil || !st.Mode().IsRegular() || st.Size() > 16<<20 {
			return d
		}
	}
	tx, err := logpolicy.CurrentTransaction(d.path)
	if err != nil || tx.Version != "" && !tx.Committed {
		return d
	}
	d.version, d.receiptOK = tx.Version, true
	root, err := installedConfig()
	if err != nil {
		return d
	}
	d.instances, err = root.NormalizeInstances()
	d.configOK = err == nil
	d.disabled = root.LogHistory.Mode == "off"
	return d
}

func (d logDeployment) confirms(c logstore.Catalog) bool {
	return !d.managed || d.state == "active" && d.pid == c.Process.PID && d.pid > 0 && d.receiptOK && d.version == c.Version
}

type logRow struct {
	logstore.Entry
	// An unresolved configuration can be displayed but never selected
	// by a guessed binding or operator-supplied display name.
	placeholder      int
	historicalParams bool
}

func (r logRow) hasParams() bool {
	return r.Protocol != "" || r.ListenPort > 0 || r.Kernel != "" || r.Level != ""
}

type logList struct {
	rows             []logRow
	messages         []string
	nodes, instances int
	active, history  bool
}

func (l *logList) addUnresolved(inst *config.Config, index int) {
	x := logevent.Identity{Scope: "node", Mode: "static"}
	add := func(id logevent.Identity) {
		l.rows = append(l.rows, logRow{Entry: logstore.Entry{Identity: id, Status: "unknown"}, placeholder: index})
	}
	switch {
	case inst.IsMachineMode():
		x.MachineID, x.Mode, x.Scope = inst.Machine.MachineID, "machine", "instance"
		add(x)
	case inst.IsStandalone():
		x.Mode = "standalone"
		add(x)
	default:
		for _, sub := range inst.ExpandNodes() {
			x.NodeID = sub.Panel.NodeID
			add(x)
		}
	}
}
func (l *logList) order() {
	slices.SortStableFunc(l.rows, func(a, b logRow) int {
		if c := cmp.Compare(a.placeholder, b.placeholder); c != 0 {
			return c
		}
		if c := strings.Compare(a.InstanceRef, b.InstanceRef); c != 0 {
			return c
		}
		if c := cmp.Compare(a.NodeID, b.NodeID); c != 0 {
			return c
		}
		return strings.Compare(a.BindingID, b.BindingID)
	})
	ids := map[string]bool{}
	for _, row := range l.rows {
		id := row.InstanceRef
		if id == "" {
			id = strconv.Itoa(row.placeholder)
		}
		ids[id] = true
		if row.Scope == "node" {
			l.nodes++
		}
	}
	l.instances = len(ids)
}
func (l *logList) warn(msg string) { l.messages = append(l.messages, msg) }

func logBudgetNotice(b logstore.HistoryBudget) string {
	// Treat the catalog as input. Never pass through a free-form reason.
	size := func(p logstore.HistoryLimits) string {
		return fmt.Sprintf("%d MiB × %d 段，%d 天", p.SegmentMiB, p.Segments, p.RetentionDays)
	}
	switch b.Reason {
	case "history_budget_rejected":
		return "历史容量调整被拒绝。请求 " + size(b.Rejected) + "，仍使用 " + size(b.Effective) + "。"
	case "history_write_paused":
		return "为保护已有历史，已暂停写入。请求 " + size(b.Rejected) + "，请调大容量后重载。留存记录仍可查询。"
	}
	return ""
}

func (d logDeployment) serviceStopped() bool {
	return d.managed && (d.state == "inactive" || d.state == "failed")
}

type logHistoryState struct {
	current      bool // The publishing process is still live, even if history is paused.
	source, stop string
}

func (s logHistoryState) notice(fallback string) string {
	if s.stop != "" {
		return s.source + s.stop
	}
	return s.source + fallback
}

// A cold start with history off leaves the prior catalog untouched. Conversely,
// a live process can pause history or reject the YAML without exiting. Do not
// use the writer lock or the installed configuration to decide process identity.
func (d logDeployment) historyState(c logstore.Catalog) logHistoryState {
	const off = "配置已关闭历史写入，已有记录仍可查询。"
	replaced := d.managed && d.state == "active" && d.pid > 0 && c.Process.PID > 0 && d.pid != c.Process.PID
	previous := c.Stopped || replaced || d.serviceStopped()
	if !previous && c.Process.Live() {
		s := logHistoryState{current: true}
		if c.Enabled {
			return s
		}
		switch {
		case c.DisabledByConfig:
			s.stop = off
		case c.Budget.Reason == "history_write_paused":
			s.stop = logBudgetNotice(c.Budget)
		default:
			s.stop = "历史已停写，可查看留存记录。"
		}
		return s
	}

	// Never issue operational advice based on an old or unverified catalog.
	s := logHistoryState{source: "无法核实历史目录所属进程，仅显示留存记录。"}
	if previous {
		s.source = "历史来自上次运行，目录更新于 " + logTime(c.Updated) + "。"
		if d.serviceStopped() {
			s.source = "服务已停止。" + s.source
		}
	}
	switch {
	case d.configOK && d.disabled:
		s.stop = off
	case c.DisabledByConfig:
		// The catalog keeps its last budget decision even after manual off.
		s.stop = "当时配置已关闭历史写入，当前写入状态无法确认。"
	case c.Budget.Reason == "history_write_paused":
		s.stop = "曾因容量保护暂停写入，当前写入状态无法确认。"
	case c.Budget.Reason == "history_budget_rejected":
		s.stop = "曾拒绝历史容量调整，当前生效容量无法确认。"
	}
	return s
}

func (cl logClient) inventory() logList {
	var l logList
	d := cl.observe()
	if d.managed && !d.configOK {
		l.warn("配置不可读或验证未完成，仅显示可核验的最后记录。")
	}
	if !d.managed {
		l.warn("未检测到本机服务管理器，以下为本地留存目录。")
	}
	if d.configOK && len(d.instances) == 0 {
		l.warn("当前未绑定实例，可查看进程日志或历史绑定。")
	}
	r, err := logstore.OpenReader(cl.dir, cl.state)
	var c logstore.Catalog
	if err == nil {
		defer r.Close()
		c, err = r.Catalog()
	}
	if err != nil {
		l.warn(queryError(err).Error())
		if d.configOK && d.disabled {
			l.warn("配置已关闭历史写入。")
		}
		l.warn(logRawHelp)
		for i, inst := range d.instances {
			l.addUnresolved(inst, i+1)
		}
		l.order()
		return l
	}
	links, proof := r.CheckLinks(c)
	if proof != nil {
		l.warn("无法验证绑定映射，运行状态未知。可按完整绑定标识查询历史。")
	}
	if c.History.Dropped > 0 || c.History.Partial > 0 || c.History.Fault != "" {
		l.warn(fmt.Sprintf("历史存在缺口或写入异常。丢弃 %d，部分写入 %d。", c.History.Dropped, c.History.Partial))
	}
	state := d.historyState(c)
	writing := state.current && r.Writing(c) && d.confirms(c)
	if msg := state.notice(""); msg != "" {
		l.warn(msg)
	}
	if state.current && c.Enabled {
		if msg := logBudgetNotice(c.Budget); msg != "" {
			l.warn(msg)
		}
		if !writing {
			l.warn("无法确认当前写入进程，显示最后记录。")
		}
		if d.configOK && d.disabled {
			l.warn("配置要求停写，当前进程仍报告历史已开启。")
		}
	}
	l.active = writing && proof == nil && d.managed && d.configOK
	linked := map[string]bool{}
	if d.configOK && proof == nil {
		for i, inst := range d.instances {
			ref := links.ConfigRef(d.path, inst)
			if ref == "" {
				l.addUnresolved(inst, i+1)
			} else {
				linked[ref] = true
			}
		}
	}
	children := map[string]bool{}
	for _, e := range c.Entries {
		if e.Scope == "node" {
			children[e.InstanceRef] = true
		}
	}
	for _, e := range c.Entries {
		if e.Scope == "instance" && children[e.InstanceRef] {
			continue
		}
		if d.configOK && proof == nil && !linked[e.InstanceRef] {
			continue
		}
		if e.Scope != "node" && e.Scope != "instance" {
			continue
		}
		if !l.active {
			e.Candidate = nil
			e.Status = "unknown"
			if d.serviceStopped() {
				e.Status = "stopped"
			}
		} else if e.Status == "running" && (e.Phase != "active" || e.Generation == 0 || e.Kernel == "" || e.ListenPort == 0) {
			e.Status = "unknown"
		}
		// Only a verified active generation keeps "running" above. A
		// candidate does not replace that generation until it is promoted.
		row := logRow{Entry: e}
		row.historicalParams = e.Status != "running" && row.hasParams()
		l.rows = append(l.rows, row)
	}
	if len(l.rows) == 0 && len(d.instances) > 0 {
		l.warn("绑定版本与目录不一致，请刷新或选择 H 查看旧历史。")
	}
	if len(d.instances) > 0 && d.configOK && len(linked) < len(d.instances) {
		l.warn("部分配置未匹配到当前目录，请刷新或按 H 查看历史。")
	}
	l.order()
	return l
}

func (cl logClient) previous(ctx context.Context) (logList, error) {
	l := logList{history: true}
	r, err := logstore.OpenReader(cl.dir, cl.state)
	if err != nil {
		return l, err
	}
	defer r.Close()
	entries, rep, err := r.Historical(ctx)
	if err != nil {
		return l, err
	}
	if rep.Bad != 0 || rep.Incomplete || rep.Gap {
		l.warn("历史存在缺口或无法确认完整性，仅列出可核验的绑定。")
	}
	for _, e := range entries {
		l.rows = append(l.rows, logRow{Entry: e})
	}
	l.order()
	return l, nil
}

func (l logList) selectRow(i int, next logList) (logRow, error) {
	stale := &logError{2, "清单或绑定已变化，请按 R 刷新，或按 H 查看旧历史。"}
	if i < 1 || i > len(l.rows) || i > len(next.rows) || l.history != next.history {
		return logRow{}, stale
	}
	old, row := l.rows[i-1], next.rows[i-1]
	if old.BindingID == "" {
		return logRow{}, &logError{3, "此配置尚无可验证的日志绑定，请刷新或选择历史。"}
	}
	if old.BindingID != row.BindingID || old.InstanceRef != row.InstanceRef || old.NodeID != row.NodeID || old.Scope != row.Scope {
		return logRow{}, stale
	}
	return row, nil
}

func logTime(t time.Time) string {
	if t.IsZero() {
		return "未知"
	}
	return t.Local().Format("2006-01-02 15:04:05.000 -0700")
}
func logKernel(k string) string {
	switch k {
	case "singbox":
		return "sing-box"
	case "xray":
		return "Xray"
	}
	return "未知"
}
func logEndpoint(e logstore.Entry) string {
	p, port := strings.ToUpper(e.Protocol), "未知"
	if p == "" {
		p = "未知"
	}
	if e.ListenPort > 0 {
		port = strconv.Itoa(e.ListenPort)
	}
	return p + " / " + port
}
func logMode(e logevent.Identity) string {
	switch e.Mode {
	case "standalone":
		return "独立运行"
	case "machine":
		return fmt.Sprintf("机器 %d", e.MachineID)
	}
	return "静态"
}
func logTarget(e logevent.Identity) string {
	if e.Scope == "process" {
		return "进程"
	}
	if e.Scope == "instance" {
		return "实例"
	}
	if e.Mode == "standalone" {
		return "本地"
	}
	return "节点 " + strconv.Itoa(e.NodeID)
}
func logState(e logstore.Entry) string {
	if e.Scope == "instance" && (e.Status == "configured" || e.Status == "discovering") {
		return "尚无已确认子节点"
	}
	s := map[string]string{"running": "运行中", "stopped": "已停止", "waiting": "等待用户", "failed": "失败", "stopping": "正在停止", "starting": "启动中", "historical": "历史只读", "configured": "已配置", "discovering": "发现中"}
	if s[e.Status] != "" {
		return s[e.Status]
	}
	return "未知"
}
func logLine(e logstore.Event, withOwner bool) string {
	t := e.Time.Local().Format("15:04:05.000")
	source := "node-u"
	if e.Source == "kernel" {
		source = logKernel(e.Kernel)
		if e.Kernel == "" {
			source = "kernel"
		}
	}
	owner := ""
	if withOwner {
		t = logTime(e.Time)
		if e.Scope == "process" {
			owner = "[进程] "
		} else {
			owner = "[" + e.InstanceRef + " " + logTarget(e.Identity) + " " + e.BindingID + "] "
		}
	}
	suffix := ""
	if e.Truncated {
		suffix = " [已截断]"
	}
	if e.Phase == "failed" || e.Phase == "starting" || e.Phase == "retiring" {
		suffix += " [" + e.Phase + "]"
	}
	text := logstore.SafeText(e.Message)
	if text == "" {
		text = e.Code
	}
	if e.Module != "" && !strings.HasPrefix(text, e.Module) {
		text = e.Module + " · " + text
	}
	return fmt.Sprintf("%s %s%-5s [%s] %s%s", t, owner, strings.ToUpper(e.NativeLevel), source, text, suffix)
}
