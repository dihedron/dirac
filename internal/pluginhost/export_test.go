package pluginhost

import "context"

// CrashForTest kills the plugin process, then reports the failure as two callers
// of the same dead process would: first with ctx, then once more, late.
func (p *ManagedPlugin) CrashForTest(ctx context.Context, callErr error) (restarts int) {
	sc, err := p.activeScanner()
	if err != nil {
		return -1
	}
	p.mu.RLock()
	client := p.client
	p.mu.RUnlock()
	client.Kill()
	p.handleFailure(ctx, sc, callErr)
	p.handleFailure(ctx, sc, callErr)
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.restarts
}
