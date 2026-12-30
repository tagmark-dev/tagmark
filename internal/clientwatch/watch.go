package clientwatch

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"
)

const (
	DefaultInterval       = 1 * time.Second
	MinInterval           = 200 * time.Millisecond
	DefaultIdleAfter      = 60 * time.Second
	DefaultProbeThreshold = 5
	idleCacheTTL          = 5 * time.Second
)

// Options configures Run.
type Options struct {
	Version           string
	Home              string
	ClientFilter      []string
	IncludeAllClients bool
	PIDs              []int
	Interval          time.Duration
	Duration          time.Duration // 0 means run until ctx is cancelled
	IdleAfter         time.Duration
	ProbeThreshold    int
	Allowlist         *Allowlist
	Mode              string     // "passive", "proxy", "passive+proxy"
	WrappedCommand    bool       // true when watching a freshly launched `-- COMMAND`
	ProxyAddr         string     // display listen address when proxy is enabled
	ProxyPort         uint16     // loopback proxy port to exclude from localhost-probe
	ProxyBindIP       netip.Addr // loopback proxy IP
	ProxyEvents       <-chan ProxyConnect
	ProxyDropped      func() int64 // optional dropped-event counter from watchproxy
	ProxyClientID     string       // attribution ID for proxy events
	ProxyDisplay      string
	OnAlert           func(Alert) // optional live callback as each new alert fires

	// Injectable hooks for deterministic testing.
	Now           func() time.Time
	ListProcesses func(context.Context) ([]ProcessInfo, string)
	ListSockets   func(context.Context, []ProcessInfo) ([]SocketConn, string)
	IsIdle        func(clientID string, now time.Time) bool
}

// Run executes the runtime watch loop until ctx is cancelled or opts.Duration
// elapses, returning the final Report.
func Run(ctx context.Context, opts Options) *Report {
	wallStart := time.Now()
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	if interval < MinInterval {
		interval = MinInterval
	}
	idleAfter := opts.IdleAfter
	if idleAfter <= 0 {
		idleAfter = DefaultIdleAfter
	}
	if opts.ProbeThreshold <= 0 {
		opts.ProbeThreshold = DefaultProbeThreshold
	}
	mode := opts.Mode
	if mode == "" {
		if opts.ProxyEvents != nil {
			mode = "passive+proxy"
		} else {
			mode = "passive"
		}
	}
	listProcs := opts.ListProcesses
	if listProcs == nil {
		listProcs = listProcessesOS
	}
	listSocks := opts.ListSockets
	if listSocks == nil {
		listSocks = listSocketsOS
	}

	startedAt := nowFn()
	isIdleFn := opts.IsIdle
	if isIdleFn == nil {
		isIdleFn = makeDefaultIdleChecker(opts.Home, startedAt, idleAfter, opts.WrappedCommand)
	}

	eng := NewEngine(EngineConfig{
		Allowlist:      opts.Allowlist,
		ProbeThreshold: opts.ProbeThreshold,
		ProxyPort:      opts.ProxyPort,
		ProxyAddr:      opts.ProxyBindIP,
	})

	var notEvalMu sync.Mutex
	notEvalSet := map[string]struct{}{}
	addNotEval := func(note string) {
		if note == "" {
			return
		}
		notEvalMu.Lock()
		notEvalSet[note] = struct{}{}
		notEvalMu.Unlock()
	}

	// Rule 5: always state OS limits explicitly (tailored to runtime.GOOS).
	sysDaemonNote := "privileged system daemons"
	if runtime.GOOS == "darwin" {
		sysDaemonNote = "macOS XPC system daemons (e.g. devicecheckd)"
	}
	switch mode {
	case "proxy":
		addNotEval("TLS paths, headers, and payloads (CONNECT metadata only; no TLS MITM)")
		addNotEval("clients ignoring HTTPS_PROXY and " + sysDaemonNote)
	case "passive+proxy":
		addNotEval("TLS paths, headers, and payloads (CONNECT metadata only; no TLS MITM)")
		addNotEval("sub-poll transient direct sockets (<" + interval.String() + ") and " + sysDaemonNote)
	default:
		addNotEval("TLS paths, headers, and SNI hostnames (unprivileged socket polling sees IP:port only; use --proxy for hostnames)")
		addNotEval("sub-poll transient connections (<" + interval.String() + ") and in-process syscalls")
		addNotEval(sysDaemonNote)
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if opts.Duration > 0 {
		runCtx, cancel = context.WithTimeout(ctx, opts.Duration)
		defer cancel()
	}

	emitAlerts := func(alerts []Alert) {
		if opts.OnAlert == nil {
			return
		}
		for _, a := range alerts {
			opts.OnAlert(a)
		}
	}

	selfPID := os.Getpid()
	pollOnce := func() {
		if mode == "proxy" || runCtx.Err() != nil {
			return
		}
		now := nowFn()
		allProcs, pNote := listProcs(runCtx)
		if runCtx.Err() != nil {
			return
		}
		if pNote != "" {
			addNotEval(pNote)
			return
		}
		matched := matchClientProcesses(allProcs, selfPID, opts.ClientFilter, opts.IncludeAllClients, opts.PIDs)
		conns, sNote := listSocks(runCtx, matched)
		if runCtx.Err() != nil {
			return
		}
		if sNote != "" {
			addNotEval(sNote)
			if len(conns) == 0 {
				// Avoid wiping activeFlows on a transient socket reader error.
				return
			}
		}
		idleMap := map[string]bool{}
		for _, p := range matched {
			if _, ok := idleMap[p.ClientID]; !ok {
				idleMap[p.ClientID] = isIdleFn(p.ClientID, now)
			}
		}
		emitAlerts(eng.ObserveSockets(now, matched, conns, idleMap))
	}

	proxyClientID := opts.ProxyClientID
	if proxyClientID == "" {
		proxyClientID = "proxy"
	}
	proxyDisplay := opts.ProxyDisplay
	if proxyDisplay == "" {
		proxyDisplay = "Proxied client"
	}

	// Drain proxy events concurrently in their own goroutine so slow passive
	// ps/lsof polls never stall the proxy channel or cause dropped alerts.
	var proxyWG sync.WaitGroup
	if opts.ProxyEvents != nil {
		proxyWG.Add(1)
		go func() {
			defer proxyWG.Done()
			for {
				select {
				case ev, ok := <-opts.ProxyEvents:
					if !ok {
						return
					}
					now := ev.At
					if now.IsZero() {
						now = nowFn()
					}
					emitAlerts(eng.ObserveProxy(ev, proxyClientID, proxyDisplay, isIdleFn(proxyClientID, now)))
				case <-runCtx.Done():
					// Drain any already-buffered events before exiting.
					for {
						select {
						case ev, ok := <-opts.ProxyEvents:
							if !ok {
								return
							}
							now := ev.At
							if now.IsZero() {
								now = nowFn()
							}
							emitAlerts(eng.ObserveProxy(ev, proxyClientID, proxyDisplay, isIdleFn(proxyClientID, now)))
						default:
							return
						}
					}
				}
			}
		}()
	}

	if mode == "proxy" {
		// In proxy-only mode, stop when either runCtx finishes or ProxyEvents closes.
		proxyDone := make(chan struct{})
		go func() {
			proxyWG.Wait()
			close(proxyDone)
		}()
		select {
		case <-runCtx.Done():
		case <-proxyDone:
		}
	} else {
		// Immediate initial poll before waiting on the ticker.
		pollOnce()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
	loop:
		for {
			select {
			case <-runCtx.Done():
				break loop
			case <-ticker.C:
				pollOnce()
			}
		}
	}
	proxyWG.Wait()

	if opts.ProxyDropped != nil {
		if d := opts.ProxyDropped(); d > 0 {
			addNotEval(fmt.Sprintf("%d proxy event(s) dropped under load", d))
		}
	}

	notEvalMu.Lock()
	notEval := make([]string, 0, len(notEvalSet))
	for n := range notEvalSet {
		notEval = append(notEval, n)
	}
	notEvalMu.Unlock()
	sort.Strings(notEval)

	endedAt := nowFn()
	rep := eng.Snapshot(opts.Version, mode, opts.ProxyAddr, runtime.GOOS, runtime.GOARCH, startedAt, endedAt, notEval)
	// Use wall-clock duration when opts.Now was not mocked or endedAt == startedAt.
	if opts.Now == nil {
		rep.DurationMS = time.Since(wallStart).Milliseconds()
	}
	return rep
}

func makeDefaultIdleChecker(home string, watchStart time.Time, idleAfter time.Duration, wrappedCommand bool) func(string, time.Time) bool {
	type cachedIdle struct {
		checkedAt time.Time
		idle      bool
	}
	var mu sync.Mutex
	cache := map[string]cachedIdle{}

	return func(clientID string, now time.Time) bool {
		// Never treat a freshly launched wrapped command (`-- claude`) as idle
		// before idleAfter has elapsed since launch, even if an older session's
		// transcript on disk is stale.
		if wrappedCommand && now.Sub(watchStart) < idleAfter {
			return false
		}

		mu.Lock()
		if c, ok := cache[clientID]; ok && now.Sub(c.checkedAt) < idleCacheTTL {
			mu.Unlock()
			return c.idle
		}
		mu.Unlock()

		var idle bool
		switch clientID {
		case "claude-code":
			root := os.Getenv("CLAUDE_CONFIG_DIR")
			if root != "" {
				root = filepath.Join(root, "projects")
			} else if home != "" {
				root = filepath.Join(home, ".claude", "projects")
			}
			if latest, ok := latestClaudeActivity(root); ok {
				idle = now.Sub(latest) >= idleAfter
			} else {
				idle = now.Sub(watchStart) >= idleAfter
			}
		case "codex-cli":
			root := os.Getenv("CODEX_HOME")
			if root != "" {
				root = filepath.Join(root, "sessions")
			} else if home != "" {
				root = filepath.Join(home, ".codex", "sessions")
			}
			if latest, ok := latestCodexActivity(root); ok {
				idle = now.Sub(latest) >= idleAfter
			} else {
				idle = now.Sub(watchStart) >= idleAfter
			}
		default:
			idle = now.Sub(watchStart) >= idleAfter
		}

		mu.Lock()
		cache[clientID] = cachedIdle{checkedAt: now, idle: idle}
		mu.Unlock()
		return idle
	}
}

// latestClaudeActivity finds the most recent transcript modification time under
// ~/.claude/projects/<project>/*.jsonl without dropping active sessions behind
// a lexicographic cutoff.
func latestClaudeActivity(root string) (time.Time, bool) {
	if root == "" {
		return time.Time{}, false
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return time.Time{}, false
	}
	newest := info.ModTime()
	projects, err := os.ReadDir(root)
	if err != nil {
		return newest, true
	}
	type dirMod struct {
		path string
		mod  time.Time
	}
	var dirs []dirMod
	for _, p := range projects {
		if !p.IsDir() {
			continue
		}
		if fi, err := p.Info(); err == nil {
			if fi.ModTime().After(newest) {
				newest = fi.ModTime()
			}
			dirs = append(dirs, dirMod{path: filepath.Join(root, p.Name()), mod: fi.ModTime()})
		}
	}
	// Check the 16 most recently modified project folders in full so busy
	// projects with >50 historical UUID files still find the active session.
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].mod.After(dirs[j].mod) })
	if len(dirs) > 16 {
		dirs = dirs[:16]
	}
	for _, d := range dirs {
		files, err := os.ReadDir(d.path)
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			if fi, err := f.Info(); err == nil && fi.ModTime().After(newest) {
				newest = fi.ModTime()
			}
		}
	}
	return newest, true
}

// latestCodexActivity descends ~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl
// (depth 4), following the newest date directories first.
func latestCodexActivity(root string) (time.Time, bool) {
	if root == "" {
		return time.Time{}, false
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return time.Time{}, false
	}
	newest := info.ModTime()
	walkNewestDateDir(root, 0, &newest)
	return newest, true
}

func walkNewestDateDir(dir string, depth int, newest *time.Time) {
	if depth > 3 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var subdirs []string
	for _, e := range entries {
		if fi, err := e.Info(); err == nil && fi.ModTime().After(*newest) {
			*newest = fi.ModTime()
		}
		if e.IsDir() {
			subdirs = append(subdirs, e.Name())
		}
	}
	if len(subdirs) == 0 {
		return
	}
	// Date folders (YYYY, MM, DD) sort newest-last lexicographically; inspect
	// the latest 2 branches at each level (handles month/year rollovers).
	sort.Strings(subdirs)
	start := len(subdirs) - 2
	if start < 0 {
		start = 0
	}
	for i := len(subdirs) - 1; i >= start; i-- {
		walkNewestDateDir(filepath.Join(dir, subdirs[i]), depth+1, newest)
	}
}
