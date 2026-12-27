package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/logstore"
	"golang.org/x/term"
)

const logKeys = "[A] 全部来源  [K] 内核  [N] node-u  [B] 返回  [Q] 退出"

type logMenu struct {
	client logClient
	input  <-chan byte
	out    io.Writer
	narrow bool
	err    error
}

func (cl logClient) menu(ctx context.Context, in, out *os.File) (result error) {
	fd := int(in.Fd())
	width, _, _ := term.GetSize(int(out.Fd()))
	before, err := term.MakeRaw(fd)
	if err != nil {
		return &logError{1, "无法进入交互终端。"}
	}
	defer func() {
		if term.Restore(fd, before) != nil && result == nil {
			result = &logError{1, "终端已断开，无法恢复终端设置。"}
		}
	}()
	ctx, cancel := context.WithCancel(ctx)
	keys := make(chan byte, 128)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(keys)
		readLogKeys(ctx, in, keys)
	}()
	defer func() { cancel(); <-done }()
	m := logMenu{client: cl, input: keys, out: out, narrow: width > 0 && width < 90}
	m.list(ctx, false)
	if m.err != nil {
		return &logError{1, "终端输出失败。"}
	}
	return nil
}

// Only the foreground loop writes to the TTY. MakeRaw disables ONLCR.
func (m *logMenu) print(text string) {
	if m.err == nil {
		_, m.err = io.WriteString(m.out, strings.ReplaceAll(text, "\n", "\r\n"))
	}
}
func (m *logMenu) say(text string) { m.print(text + "\n") }
func (m *logMenu) warn(err error) {
	if e := queryError(err); e != nil && e.Error() != "" {
		m.say(e.Error())
	}
}

func logAlias(row logRow) string {
	if len(row.InstanceRef) >= 13 {
		return row.InstanceRef[:13]
	}
	return "未确认配置 " + strconv.Itoa(row.placeholder)
}
func (m *logMenu) draw(l logList) {
	if l.history {
		m.say("\n历史绑定 · 只读 · " + strconv.Itoa(len(l.rows)) + " 项")
	} else {
		m.say(fmt.Sprintf("\n本机受管部署   %d 个实例   %d 个节点", l.instances, l.nodes))
	}
	for _, msg := range l.messages {
		m.say(msg)
	}
	var current, recorded bool
	refs := map[string]string{}
	clashes := map[string]bool{}
	for _, row := range l.rows {
		if row.historicalParams {
			recorded = true
		} else if row.hasParams() {
			current = true
		}
		name := logAlias(row)
		if prev, found := refs[name]; found && prev != row.InstanceRef {
			clashes[name] = true
		}
		refs[name] = row.InstanceRef
	}
	mixed := recorded && current && !l.history
	if mixed {
		m.say("* 表示最后记录的参数，可能已变更。")
	} else if recorded && !l.history {
		m.say("协议、端口和内核为最后记录，可能已变更。")
	}
	if len(l.rows) == 0 {
		if l.history {
			m.say("没有可读的历史绑定。")
		} else {
			m.say("没有可确认的节点。")
		}
	} else {
		m.say("编号  实例  模式  节点 ID  协议 / 端口  内核  状态")
	}
	for i, row := range l.rows {
		e := row.Entry
		mark := ""
		if mixed && row.historicalParams {
			mark = "*"
		}
		left := fmt.Sprintf("[%d]%s %s  %s  %s", i+1, mark, logAlias(row), logMode(e.Identity), logTarget(e.Identity))
		status := logState(e)
		if row.placeholder > 0 && row.Scope == "instance" {
			status = "尚未确认子节点"
		}
		right := logEndpoint(e) + "  " + logKernel(e.Kernel) + "  " + status
		if m.narrow {
			m.say(left)
			m.say("    " + right)
		} else {
			m.say(left + "  " + right)
		}
		if l.history || (m.narrow || clashes[logAlias(row)]) && row.BindingID != "" {
			m.say(row.InstanceRef)
			m.say(row.BindingID)
		}
		if l.history {
			m.say("最后事件 " + logTime(row.Updated))
		}
	}
	if l.history {
		m.say("[B] 返回  [R] 刷新  [Q] 退出")
	} else {
		m.say("[0] 全部日志  [G] 进程日志  [H] 历史绑定  [R] 刷新  [Q] 退出")
	}
}

func upperKey(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - 'a' + 'A'
	}
	return c
}

// Numeric choices are line-oriented. Letters in navigation and follow
// mode act immediately. Never echo pasted text or terminal control codes.
func (m *logMenu) choose(ctx context.Context, history bool) (key byte, n int) {
	var digits []byte
	invalid := false
	m.print("输入编号 > ")
	defer m.say("")
	for m.err == nil {
		select {
		case <-ctx.Done():
			return 'Q', 0
		case b, ok := <-m.input:
			if !ok || b == 3 || b == 4 {
				return 'Q', 0
			}
			c := upperKey(b)
			if c == 27 {
				return 'B', 0
			}
			if len(digits) == 0 && !invalid {
				switch c {
				case 'Q', 'R', 'B':
					return c, 0
				case 'G', 'H':
					if !history {
						return c, 0
					}
				}
			}
			switch c {
			case 8, 127:
				if !invalid && len(digits) > 0 {
					digits = digits[:len(digits)-1]
					m.print("\b \b")
				}
			case '\r', '\n':
				if invalid || len(digits) == 0 {
					return '?', 0
				}
				i, err := strconv.Atoi(string(digits))
				if err != nil {
					return '?', 0
				}
				return '#', i
			default:
				if c >= '0' && c <= '9' && len(digits) < 9 && !invalid {
					digits = append(digits, c)
					m.print(string(c))
				} else {
					invalid = true
				}
			}
		}
	}
	return 'Q', 0
}
func (m *logMenu) load(ctx context.Context, history bool) logList {
	if !history {
		return m.client.inventory()
	}
	l, err := m.client.previous(ctx)
	if err != nil {
		l.warn(queryErrorText(err))
	}
	return l
}
func queryErrorText(err error) string {
	if e := queryError(err); e != nil {
		return e.Error()
	}
	return ""
}

// A false return goes up one level. A true return exits the entire UI.
func (m *logMenu) list(ctx context.Context, history bool) bool {
	l := m.load(ctx, history)
	m.draw(l)
	for m.err == nil && ctx.Err() == nil {
		key, i := m.choose(ctx, history)
		switch key {
		case 'Q':
			return true
		case 'B':
			if history {
				return false
			}
			m.draw(l)
			continue
		case 'R':
			l = m.load(ctx, history)
			m.draw(l)
			continue
		case 'H':
			if m.list(ctx, true) {
				return true
			}
			l = m.load(ctx, false)
			m.draw(l)
			continue
		case '?':
			m.say("请输入有效的列表编号。")
			continue
		}
		if i > len(l.rows) || i == 0 && history {
			m.say("编号超出当前列表范围。")
			continue
		}
		latest := m.load(ctx, history)
		v := logView{lines: 100, follow: latest.active}
		if key == 'G' {
			v.Process = true
			m.say("进程公共和未归属日志")
		} else if i == 0 {
			v.All = true
			m.say("全部日志 · 每条均标明归属")
		} else {
			row, err := l.selectRow(i, latest)
			if err != nil {
				m.warn(err)
				continue
			}
			v.Binding = row.BindingID
			v.liveSelection = !history
			v.follow = latest.active && !history && row.Status != "stopped" && row.Status != "failed"
			if row.Scope == "instance" && !history {
				v.Instance = row.InstanceRef
				v.Binding = ""
				v.expectedParent = row.BindingID
			}
			m.title(row)
		}
		if m.detail(ctx, v) {
			return true
		}
		l = m.load(ctx, history)
		m.draw(l)
	}
	return true
}

func (m *logMenu) title(row logRow) {
	e := row.Entry
	m.say(logAlias(row) + " · " + logMode(e.Identity) + " · " + logTarget(e.Identity) + " · " + logState(e))
	m.say(e.InstanceRef)
	m.say(e.BindingID)
	level := e.Level
	if level == "" {
		level = "未知"
	}
	params := logEndpoint(e) + " · " + logKernel(e.Kernel) + " · 内核阈值 " + level
	if e.Status == "historical" {
		m.say("历史记录参数 · " + params)
		m.say("最后事件 " + logTime(e.Updated))
		return
	}
	if row.historicalParams {
		params = "最后记录参数 · " + params
	}
	m.say(params)
	if e.Status != "running" {
		m.say("记录更新时间 " + logTime(e.Updated))
	}
	if row.historicalParams {
		m.say("当前运行参数无法核实，可能已变更。")
	}
	if e.Candidate != nil && e.Candidate.Phase == "starting" {
		m.say("候选内核验证中。")
	}
}

type logPage struct {
	text string
	end  bool
	err  error
}

func (m *logMenu) detail(ctx context.Context, v logView) bool {
	for m.err == nil && ctx.Err() == nil {
		source := map[string]string{"": "全部来源", "kernel": "内核", "node-u": "node-u"}[v.Source]
		m.say(fmt.Sprintf("── 重绘起点 · %s · 最近 100 条匹配记录 ──", source))
		key := m.page(ctx, v)
		switch key {
		case 'A':
			v.Source = ""
		case 'K':
			v.Source = "kernel"
		case 'N':
			v.Source = "node-u"
		case 'Q':
			return true
		default:
			return false
		}
	}
	return true
}

// The header belongs to one rendering only. Include the UTC offset to
// disambiguate repeated wall times during a daylight-saving transition.
type logPageDate string

func (d *logPageDate) header(local time.Time) string {
	key := logPageDate(local.Format("2006-01-02 -0700"))
	if *d == key {
		return ""
	}
	*d = key
	return "── " + string(key) + " ──"
}

// Cancellation is joined before the next redraw. The reader never writes
// to a closed terminal, nor can it deliver a stale row after a key switch.
func (m *logMenu) page(ctx context.Context, v logView) byte {
	ctx, cancel := context.WithCancel(ctx)
	pages := make(chan logPage, 32)
	stopped := make(chan struct{})
	defer func() { cancel(); <-stopped }()
	go func() {
		defer close(stopped)
		push := func(p logPage) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case pages <- p:
				return nil
			}
		}
		var date logPageDate
		withOwner := v.All || v.Instance != ""
		out := logOutput{menu: true, notice: func(t string) error { return push(logPage{text: t}) },
			line: func(e logstore.Event) error {
				if !withOwner {
					if h := date.header(e.Time.Local()); h != "" {
						if err := push(logPage{text: h}); err != nil {
							return err
						}
					}
				}
				return push(logPage{text: logLine(e, withOwner)})
			}}
		err := m.client.query(ctx, v, &out)
		_ = push(logPage{end: true, err: err})
	}()
	for m.err == nil {
		select {
		case <-ctx.Done():
			return 'Q'
		case b, ok := <-m.input:
			if !ok || b == 3 || b == 4 {
				return 'Q'
			}
			switch c := upperKey(b); c {
			case 27, 'B':
				return 'B'
			case 'Q', 'A', 'K', 'N':
				return c
			case '\n', '\r':
			default:
				m.say(logKeys)
			}
		case p := <-pages:
			if p.end {
				if p.err != nil {
					m.warn(p.err)
					if errors.Is(p.err, logstore.ErrUnavailable) {
						m.say(logRawHelp)
					}
				} else if !v.follow {
					m.say("只读回放结束，返回列表。")
				}
				return 'B'
			}
			m.say(p.text)
		}
	}
	return 'Q'
}
