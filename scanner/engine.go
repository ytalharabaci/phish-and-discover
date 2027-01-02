package scanner

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/ytalharabaci/phish-and-discover/logger"
	"github.com/ytalharabaci/phish-and-discover/models"
	"github.com/ytalharabaci/phish-and-discover/pkg/network"
)

// ── WebSocket Support for Live Scanner Logs ────────────────────────────────────

// ScannerLogHub manages WebSocket connections for streaming live scan logs to the UI.
type ScannerLogHub struct {
	clients    map[*websocket.Conn]bool
	broadcast  chan string
	register   chan *websocket.Conn
	unregister chan *websocket.Conn
	mu         sync.RWMutex
}

var logHub *ScannerLogHub

// InitScannerHub initializes the WebSocket hub for scan logs.
func InitScannerHub() {
	logHub = &ScannerLogHub{
		clients:    make(map[*websocket.Conn]bool),
		broadcast:  make(chan string, 2048),
		register:   make(chan *websocket.Conn),
		unregister: make(chan *websocket.Conn),
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[FATAL] ScannerLogHub panic: %v", r)
			}
		}()
		logHub.run()
	}()
}

func (h *ScannerLogHub) run() {
	for {
		select {
		case client := <-h.register:
			h.mu.Lock()
			h.clients[client] = true
			h.mu.Unlock()
		case client := <-h.unregister:
			h.mu.Lock()
			delete(h.clients, client)
			h.mu.Unlock()
			client.Close()
		case msg := <-h.broadcast:
			h.mu.RLock()
			for client := range h.clients {
				client.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if err := client.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
					h.mu.RUnlock()
					go func(c *websocket.Conn) {
						defer func() { recover() }()
						h.unregister <- c
					}(client)
					h.mu.RLock()
				}
			}
			h.mu.RUnlock()
		}
	}
}

func ScannerWSHandler(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Upgrade(w, r, nil, 1024, 1024)
	if err != nil {
		http.Error(w, "upgrade failed", http.StatusBadRequest)
		return
	}
	logHub.register <- conn
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[scanner] ws connection handler panic: %v", r)
			}
			logHub.unregister <- conn
		}()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()
}

// ── Scanner Engine State ──────────────────────────────────────────────────────

type ScanState struct {
	Running bool
	Tool    string
	Target  string
	Started time.Time
	mu      sync.RWMutex
}

var scanState = &ScanState{}

func GetScanState() *ScanState { return scanState }

func (s *ScanState) IsScanRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Running
}

func (s *ScanState) AcquireLock(tool, target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Running {
		return fmt.Errorf("scan already in progress (tool: %s, target: %s)", s.Tool, s.Target)
	}
	s.Running = true
	s.Tool = tool
	s.Target = target
	s.Started = time.Now()
	return nil
}

func (s *ScanState) Status() (bool, string, string, time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Running, s.Tool, s.Target, s.Started
}

func (s *ScanState) ReleaseLock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Running = false
}

// ── Active Scan Context Management ───────────────────────────────────────────

var (
	activeScans   = make(map[uint]context.CancelFunc)
	activeScansMu sync.Mutex
)

func RegisterScan(scanID uint, cancel context.CancelFunc) {
	activeScansMu.Lock()
	defer activeScansMu.Unlock()
	activeScans[scanID] = cancel
}

func UnregisterScan(scanID uint) {
	activeScansMu.Lock()
	defer activeScansMu.Unlock()
	delete(activeScans, scanID)
}

func StopScan(scanID uint) error {
	activeScansMu.Lock()
	cancel, ok := activeScans[scanID]
	activeScansMu.Unlock()
	if !ok {
		return fmt.Errorf("no active scan found for ID %d", scanID)
	}
	cancel()
	UnregisterScan(scanID)
	_ = models.UpdateScanTaskProgress(scanID, "stopped", 0)
	emitLog(fmt.Sprintf("[DISCOVER] !! Scan %d stopped by user", scanID))
	return nil
}

func emitLog(msg string) {
	log.Println(msg)
	if logHub != nil {
		select {
		case logHub.broadcast <- msg:
		default:
		}
	}
}

// ── DiscoverScanService Implementation ────────────────────────────────────────

type DiscoverScanService struct {
	Executor ToolExecutor
	State    *ScanState
}

var DefaultScanService ScanService

func InitDefaultService() {
	DefaultScanService = &DiscoverScanService{
		Executor: &DefaultExecutor{Persister: &GormPersister{}},
		State:    scanState,
	}
}

func (s *DiscoverScanService) RunScannerTool(userID int64, scanID uint, toolName, target, ifaceName string, opts models.ScanOptions) error {
	if err := ensureInterfaceForScan(toolName, target, ifaceName); err != nil {
		return err
	}
	if err := s.State.AcquireLock(toolName, target); err != nil {
		return err
	}

	go func() {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("Scanner panic", "tool", toolName, "error", r, "target", target)
				emitLog(fmt.Sprintf("[FATAL] Scanner panic in %s: %v", toolName, r))
			}
			_ = models.UpdateScanTaskProgress(scanID, "done", 100)
			s.State.ReleaseLock()
		}()

		_ = models.UpdateScanTaskProgress(scanID, "running", 20)
		args := buildScannerArgs(toolName, target, ifaceName, opts)

		// Structured logging with slog
		log := logger.With("task_id", scanID, "tool", toolName, "target", target, "interface", ifaceName)
		log.Info("Starting scanner tool execution")
		emitLog(fmt.Sprintf("[DISCOVER] ▶ Starting %s on target=%s", strings.ToUpper(toolName), target))

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		RegisterScan(scanID, cancel)
		defer UnregisterScan(scanID)

		// ── Interface Drop Protection: Stop scan if tun interface disappears ──
		if strings.HasPrefix(ifaceName, "tun") {
			go func() {
				ticker := time.NewTicker(5 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
						_, _, connected, _ := network.GlobalTunnelManager().AgentConnected()
						if !connected {
							log.Warn("TUN interface dropped, stopping dependent scan tasks")
							emitLog("[DISCOVER] !! FATAL: TUN interface lost. Stopping scan to prevent data leakage.")
							cancel()
							return
						}
					}
				}
			}()
		}

		if err := s.Executor.Execute(ctx, userID, toolName, target, ifaceName, args); err != nil {
			log.Error("Scanner tool execution failed", "error", err)
			emitLog(fmt.Sprintf("[ERROR] %s failed: %v", toolName, err))
			_ = models.UpdateScanTaskProgress(scanID, "failed", 0)
			return
		}

		_ = models.UpdateScanTaskProgress(scanID, "running", 90)
		log.Info("Scanner tool execution finished")
		emitLog(fmt.Sprintf("[DISCOVER] ✔ %s finished", strings.ToUpper(toolName)))
	}()
	return nil
}

func (s *DiscoverScanService) RunDiscovery(userID int64, scanID uint, target, ifaceName string, opts models.ScanOptions) error {
	if err := ensureInterfaceForScan("discovery", target, ifaceName); err != nil {
		return err
	}
	if err := s.State.AcquireLock("discovery", target); err != nil {
		return err
	}

	go func() {
		defer func() {
			if r := recover(); r != nil {
				emitLog(fmt.Sprintf("[FATAL] Discovery pipeline panic: %v", r))
			}
			_ = models.UpdateScanTaskProgress(scanID, "done", 100)
			s.State.ReleaseLock()
		}()

		emitLog("[DISCOVER] ═══ STARTING FULL DISCOVERY PIPELINE ════════════")
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour) // Extended timeout for deep discovery
		RegisterScan(scanID, cancel)
		defer UnregisterScan(scanID)

		// ── PHASE 1: OSINT & Asset Discovery ──────────────────────────────────
		_ = models.UpdateScanTaskProgress(scanID, "running", 5)
		emitLog("[DISCOVER] Phase 1a — Subdomain Discovery (Subfinder)")
		subArgs := buildScannerArgs("subfinder", target, ifaceName, opts)
		subs, _ := s.Executor.Collect(ctx, userID, "subfinder", target, ifaceName, subArgs)
		if ctx.Err() != nil {
			return
		}

		emitLog("[DISCOVER] Phase 1b — DNS Resolution & Wildcard Filtering (DNSx)")
		// DNSx resolution for discovered subdomains
		dnsTargets := deduplicateTargets(append(subs, target))
		dnsArgs := append([]string{"dnsx", "-json", "-silent", "-wd", target}, targetsToArgs("-d", dnsTargets)...)
		resolved, _ := s.Executor.Collect(ctx, userID, "dnsx", target, ifaceName, dnsArgs)
		if ctx.Err() != nil {
			return
		}
		if len(resolved) == 0 {
			resolved = dnsTargets
		}

		// ── PHASE 2: Network & Port Scanning ──────────────────────────────────
		_ = models.UpdateScanTaskProgress(scanID, "running", 25)
		emitLog(fmt.Sprintf("[DISCOVER] Phase 2 — Port Scanning (%d targets) (Naabu)", len(resolved)))
		naabuArgs := append([]string{"naabu", "-json", "-silent", "-top-ports", "1000"}, targetsToArgs("-host", resolved)...)
		if ifaceName != "" {
			naabuArgs = append(naabuArgs, "-interface", ifaceName)
		}
		openPorts, _ := s.Executor.Collect(ctx, userID, "naabu", target, ifaceName, naabuArgs)
		if ctx.Err() != nil {
			return
		}
		if len(openPorts) == 0 {
			openPorts = resolved
		} // Fallback to IPs if no ports found

		// ── PHASE 3: Surface Mapping & HTTP Probing ───────────────────────────
		_ = models.UpdateScanTaskProgress(scanID, "running", 45)
		emitLog(fmt.Sprintf("[DISCOVER] Phase 3a — HTTP Probing (%d targets) (Httpx)", len(openPorts)))
		httpxArgs := append([]string{"httpx", "-json", "-silent", "-tech-detect", "-status-code"}, targetsToArgs("-u", openPorts)...)
		liveURLs, _ := s.Executor.Collect(ctx, userID, "httpx", target, ifaceName, httpxArgs)
		if ctx.Err() != nil {
			return
		}

		emitLog("[DISCOVER] Phase 3b — TLS/SSL Analysis (TLSx)")
		tlsArgs := append([]string{"tlsx", "-json", "-silent", "-san"}, targetsToArgs("-u", openPorts)...)
		_, _ = s.Executor.Collect(ctx, userID, "tlsx", target, ifaceName, tlsArgs)
		if ctx.Err() != nil {
			return
		}

		// ── PHASE 4: Crawling & Spidering ─────────────────────────────────────
		_ = models.UpdateScanTaskProgress(scanID, "running", 70)
		if len(liveURLs) > 0 {
			emitLog(fmt.Sprintf("[DISCOVER] Phase 4 — Crawling & Spidering (%d URLs) (Katana)", len(liveURLs)))
			// Limit crawling to top 10 discovery URLs to avoid infinite loops in discovery mode
			crawlTargets := liveURLs
			if len(crawlTargets) > 10 {
				crawlTargets = crawlTargets[:10]
			}
			for _, url := range crawlTargets {
				if ctx.Err() != nil {
					break
				}
				katanaArgs := []string{"katana", "-u", url, "-json", "-silent", "-jc", "-d", "2"}
				_, _ = s.Executor.Collect(ctx, userID, "katana", target, ifaceName, katanaArgs)
			}
		}

		// ── PHASE 5: Vulnerability Scanning ───────────────────────────────────
		_ = models.UpdateScanTaskProgress(scanID, "running", 85)
		vulnTargets := deduplicateTargets(append(liveURLs, resolved...))
		emitLog(fmt.Sprintf("[DISCOVER] Phase 5 — Vulnerability Scanning (%d targets) (Nuclei)", len(vulnTargets)))
		// We process nuclei one by one to better track progress and avoid massive CLI arg lists
		for i, vTarget := range vulnTargets {
			if ctx.Err() != nil {
				break
			}
			prog := 85 + (i * 14 / len(vulnTargets))
			_ = models.UpdateScanTaskProgress(scanID, "running", prog)
			nucleiArgs := []string{"nuclei", "-u", vTarget, "-json", "-silent"}
			_ = s.Executor.Execute(ctx, userID, "nuclei", vTarget, ifaceName, nucleiArgs)
		}

		// ── PHASE 6: Mail Security Posture ────────────────────────────────────
		if ctx.Err() == nil {
			_ = models.UpdateScanTaskProgress(scanID, "running", 99)
			emitLog("[DISCOVER] Phase 6 — Mail Security Posture (SPF/DKIM/DMARC/MTA-STS)")
			s.runMailSecInline(ctx, userID, target, ifaceName)
		}

		emitLog("[DISCOVER] ═══ DISCOVERY PIPELINE COMPLETE ════════════════")
	}()
	return nil
}

func (s *DiscoverScanService) RunTask(userID int64, scanID uint, target, ifaceName string, tools []string, opts models.ScanOptions) error {
	if err := ensureInterfaceForScan("task", target, ifaceName); err != nil {
		return err
	}
	if err := s.State.AcquireLock("task", target); err != nil {
		return err
	}

	go func() {
		defer func() {
			if r := recover(); r != nil {
				emitLog(fmt.Sprintf("[FATAL] Task panic: %v", r))
			}
			_ = models.UpdateScanTaskProgress(scanID, "done", 100)
			s.State.ReleaseLock()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		RegisterScan(scanID, cancel)
		defer UnregisterScan(scanID)

		if opts.Parallel {
			var wg sync.WaitGroup
			for _, tool := range tools {
				if ctx.Err() != nil {
					break
				}
				wg.Add(1)
				go func(t string) {
					defer func() {
						if r := recover(); r != nil {
							emitLog(fmt.Sprintf("[FATAL] Parallel tool %q panic: %v", t, r))
						}
						wg.Done()
					}()
					args := buildScannerArgs(t, target, ifaceName, opts)
					_ = s.Executor.Execute(ctx, userID, t, target, ifaceName, args)
				}(tool)
			}
			wg.Wait()
		} else {
			for i, tool := range tools {
				if ctx.Err() != nil {
					break
				}
				prog := 10 + (i * 80 / len(tools))
				_ = models.UpdateScanTaskProgress(scanID, "running", prog)
				args := buildScannerArgs(tool, target, ifaceName, opts)
				_ = s.Executor.Execute(ctx, userID, tool, target, ifaceName, args)
			}
		}
	}()
	return nil
}

// ── Legacy Entry Points for Backward Compatibility ───────────────────────────

func RunScannerTool(userID int64, scanID uint, toolName, target, ifaceName string, opts models.ScanOptions) error {
	if DefaultScanService == nil {
		InitDefaultService()
	}
	return DefaultScanService.RunScannerTool(userID, scanID, toolName, target, ifaceName, opts)
}

func RunDiscovery(userID int64, scanID uint, target, ifaceName string, opts models.ScanOptions) error {
	if DefaultScanService == nil {
		InitDefaultService()
	}
	return DefaultScanService.RunDiscovery(userID, scanID, target, ifaceName, opts)
}

func RunTask(userID int64, scanID uint, target, ifaceName string, tools []string, opts models.ScanOptions) error {
	if DefaultScanService == nil {
		InitDefaultService()
	}
	return DefaultScanService.RunTask(userID, scanID, target, ifaceName, tools, opts)
}
