// Package pluginhost manages discovery, SHA-256 verification, sanitized launch,
// AutoMTLS gRPC transport, crash recovery, and shutdown of scanner plugins.
package pluginhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"sort"
	"sync"
	"time"

	"github.com/dihedron/diraq/pkg/pluginapi"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
	"github.com/hashicorp/go-plugin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	maxPluginRestarts    = 1
	pluginRestartTimeout = 10 * time.Second
)

// StartOptions configures launching discovered scanner plugins.
type StartOptions struct {
	PluginDirs             []string
	ChecksumFile           string
	Allowlist              []string
	AllowUnverifiedPlugins bool
	Logger                 *slog.Logger
}

// Manager holds all active scanner plugin handles for a scan session.
type Manager struct {
	plugins map[string]*ManagedPlugin
	logger  *slog.Logger
}

// Start discovers, verifies, launches, and calls Describe() on each matching plugin.
func Start(ctx context.Context, opts StartOptions) (*Manager, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	discovered, err := Discover(DiscoverOptions{
		PluginDirs:   opts.PluginDirs,
		ChecksumFile: opts.ChecksumFile,
		Allowlist:    opts.Allowlist,
	})
	if err != nil {
		return nil, err
	}

	for _, dp := range discovered {
		if dp.Status == VerificationFailed {
			return nil, fmt.Errorf("%w: %s: %s", ErrSecurityVerification, dp.ID, dp.Reason)
		}
		if dp.Status == VerificationUnverified {
			if !opts.AllowUnverifiedPlugins {
				return nil, fmt.Errorf("%w: %s is unverified (%s); provide checksums.sha256 or pass --allow-unverified-plugins", ErrSecurityVerification, dp.ID, dp.Reason)
			}
			logger.Warn("launching unverified plugin", "plugin_id", dp.ID, "path", dp.Path)
		}
	}

	type startResult struct {
		mp  *ManagedPlugin
		err error
	}
	results := make([]startResult, len(discovered))

	launchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	for i, dp := range discovered {
		wg.Add(1)
		go func(i int, dp DiscoveredPlugin) {
			defer wg.Done()
			mp, err := startManagedPlugin(launchCtx, dp, logger)
			if err != nil {
				errOnce.Do(func() {
					firstErr = err
					cancel()
				})
			}
			results[i] = startResult{mp: mp, err: err}
		}(i, dp)
	}
	wg.Wait()

	if firstErr != nil {
		for _, res := range results {
			if res.mp != nil {
				res.mp.Close()
			}
		}
		return nil, firstErr
	}

	mgr := &Manager{
		plugins: make(map[string]*ManagedPlugin, len(discovered)),
		logger:  logger,
	}
	for _, res := range results {
		mgr.plugins[res.mp.Info.ID] = res.mp
	}

	return mgr, nil
}

// Get returns a running plugin by ID.
func (m *Manager) Get(id string) (*ManagedPlugin, bool) {
	p, ok := m.plugins[id]
	return p, ok
}

// All returns all running plugins sorted by ID.
func (m *Manager) All() []*ManagedPlugin {
	out := make([]*ManagedPlugin, 0, len(m.plugins))
	for _, p := range m.plugins {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Info.ID < out[j].Info.ID })
	return out
}

// Close shuts down every running plugin subprocess cleanly.
func (m *Manager) Close() {
	for _, p := range m.plugins {
		p.Close()
	}
}

// ManagedPlugin wraps a live go-plugin client with crash detection and bounded restart.
type ManagedPlugin struct {
	Info DiscoveredPlugin

	logger   *slog.Logger
	mu       sync.RWMutex
	client   *plugin.Client
	scanner  pluginapi.Scanner
	metadata *scannerv1.DescribeResponse
	restarts int
	dead     bool
}

func startManagedPlugin(ctx context.Context, dp DiscoveredPlugin, logger *slog.Logger) (*ManagedPlugin, error) {
	mp := &ManagedPlugin{
		Info:   dp,
		logger: logger,
	}
	if err := mp.launch(ctx); err != nil {
		return nil, err
	}
	return mp, nil
}

func (p *ManagedPlugin) launch(ctx context.Context) error {
	cmd := exec.Command(p.Info.Path) //nolint:gosec // verified plugin binary
	cmd.Env = SanitizedEnv()

	cfg := &plugin.ClientConfig{
		HandshakeConfig: pluginapi.Handshake,
		VersionedPlugins: map[int]plugin.PluginSet{
			pluginapi.ProtocolVersion: {
				pluginapi.PluginName: &pluginapi.ScannerGRPCPlugin{},
			},
		},
		Cmd:              cmd,
		SkipHostEnv:      true,
		AllowedProtocols: []plugin.Protocol{plugin.ProtocolGRPC},
		AutoMTLS:         true,
		Logger:           newSlogBridge(p.logger, p.Info.ID),
		GRPCDialOptions: []grpc.DialOption{
			grpc.WithDefaultCallOptions(
				grpc.MaxCallRecvMsgSize(pluginapi.MaxMessageSize),
				grpc.MaxCallSendMsgSize(pluginapi.MaxMessageSize),
			),
		},
	}

	if p.Info.ExpectedSHA256 != "" {
		sumBytes, err := hex.DecodeString(p.Info.ExpectedSHA256)
		if err != nil {
			return fmt.Errorf("%w: invalid expected checksum for %s: %w", ErrSecurityVerification, p.Info.ID, err)
		}
		cfg.SecureConfig = &plugin.SecureConfig{
			Checksum: sumBytes,
			Hash:     sha256.New(),
		}
	}

	client := plugin.NewClient(cfg)
	rpcClient, err := client.Client()
	if err != nil {
		client.Kill()
		return fmt.Errorf("%w: start plugin %s: %w", ErrSecurityVerification, p.Info.ID, err)
	}

	raw, err := rpcClient.Dispense(pluginapi.PluginName)
	if err != nil {
		client.Kill()
		return fmt.Errorf("dispense plugin %s: %w", p.Info.ID, err)
	}
	scanner, ok := raw.(pluginapi.Scanner)
	if !ok {
		client.Kill()
		return fmt.Errorf("plugin %s dispensed unexpected type %T", p.Info.ID, raw)
	}

	desc, err := scanner.Describe(ctx, &scannerv1.DescribeRequest{})
	if err != nil {
		client.Kill()
		return fmt.Errorf("describe plugin %s: %w", p.Info.ID, err)
	}

	p.client = client
	p.scanner = scanner
	p.metadata = desc
	return nil
}

// ID returns the plugin's canonical ID.
func (p *ManagedPlugin) ID() string { return p.Info.ID }

// Metadata returns the cached DescribeResponse for this plugin.
func (p *ManagedPlugin) Metadata() *scannerv1.DescribeResponse {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.metadata
}

// Health queries the plugin's Health RPC.
func (p *ManagedPlugin) Health(ctx context.Context) (*scannerv1.HealthResponse, error) {
	sc, err := p.activeScanner()
	if err != nil {
		return nil, err
	}
	resp, err := sc.Health(ctx, &scannerv1.HealthRequest{})
	if err != nil {
		p.handleFailure(ctx, sc, err)
		return nil, fmt.Errorf("plugin %s health: %w", p.Info.ID, err)
	}
	return resp, nil
}

// Match invokes the plugin's Match RPC.
func (p *ManagedPlugin) Match(ctx context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	sc, err := p.activeScanner()
	if err != nil {
		return nil, err
	}
	resp, err := sc.Match(ctx, req)
	if err != nil {
		p.handleFailure(ctx, sc, err)
		return nil, fmt.Errorf("plugin %s match %s: %w", p.Info.ID, req.GetRelativePath(), err)
	}
	return resp, nil
}

// Scan invokes the plugin's Scan RPC.
func (p *ManagedPlugin) Scan(ctx context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
	sc, err := p.activeScanner()
	if err != nil {
		return nil, err
	}
	resp, err := sc.Scan(ctx, req)
	if err != nil {
		p.handleFailure(ctx, sc, err)
		return nil, fmt.Errorf("plugin %s scan %s: %w", p.Info.ID, req.GetRelativePath(), err)
	}
	return resp, nil
}

// Close terminates the underlying plugin process.
func (p *ManagedPlugin) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client != nil {
		p.client.Kill()
		p.client = nil
		p.scanner = nil
	}
}

func (p *ManagedPlugin) activeScanner() (pluginapi.Scanner, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.dead || p.scanner == nil {
		return nil, fmt.Errorf("plugin %s is no longer running", p.Info.ID)
	}
	return p.scanner, nil
}

// handleFailure restarts the plugin if the process behind sc, the scanner whose
// call returned callErr, has exited.
func (p *ManagedPlugin) handleFailure(ctx context.Context, sc pluginapi.Scanner, callErr error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	// another caller already handled this crash
	if p.client == nil || p.scanner != sc {
		return
	}
	exited := p.client.Exited()
	if !exited && status.Code(callErr) == codes.Unavailable {
		// gRPC can observe EOF on the transport microseconds before go-plugin's
		// wait goroutine marks Exited(). Poll briefly to observe process exit.
		deadline := time.Now().Add(250 * time.Millisecond)
		for time.Now().Before(deadline) {
			if p.client.Exited() {
				exited = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !exited {
		return
	}
	p.logger.Error("plugin subprocess exited unexpectedly", "plugin_id", p.Info.ID, "error", callErr)
	p.client.Kill()
	p.client = nil
	p.scanner = nil

	if p.restarts >= maxPluginRestarts {
		p.dead = true
		p.logger.Error("plugin exceeded max restarts; marking dead", "plugin_id", p.Info.ID, "restarts", p.restarts)
		return
	}

	p.restarts++
	p.logger.Warn("restarting crashed plugin", "plugin_id", p.Info.ID, "attempt", p.restarts)
	// the failed call's deadline may be spent: the restart must not inherit it
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pluginRestartTimeout)
	defer cancel()
	if err := p.launch(rctx); err != nil {
		p.dead = true
		p.logger.Error("plugin restart failed", "plugin_id", p.Info.ID, "error", err)
	}
}
