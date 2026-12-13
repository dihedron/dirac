package pluginapi_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/dihedron/dirac/pkg/pluginapi"
	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

type stubScanner struct {
	describeResp *scannerv1.DescribeResponse
	matchResp    *scannerv1.MatchResponse
	scanResp     *scannerv1.ScanResponse
	healthResp   *scannerv1.HealthResponse
	err          error
}

func (s *stubScanner) Describe(_ context.Context, _ *scannerv1.DescribeRequest) (*scannerv1.DescribeResponse, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.describeResp, nil
}

func (s *stubScanner) Match(_ context.Context, _ *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.matchResp, nil
}

func (s *stubScanner) Scan(_ context.Context, _ *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.scanResp, nil
}

func (s *stubScanner) Health(_ context.Context, _ *scannerv1.HealthRequest) (*scannerv1.HealthResponse, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.healthResp, nil
}

func TestHandshakeConstants(t *testing.T) {
	if pluginapi.Handshake.ProtocolVersion != 1 {
		t.Fatalf("ProtocolVersion = %d, want 1", pluginapi.Handshake.ProtocolVersion)
	}
	if pluginapi.Handshake.MagicCookieKey != "DIRAC_PLUGIN" {
		t.Fatalf("MagicCookieKey = %q, want DIRAC_PLUGIN", pluginapi.Handshake.MagicCookieKey)
	}
	if pluginapi.Handshake.MagicCookieValue != "dirac-scanner-v1" {
		t.Fatalf("MagicCookieValue = %q, want dirac-scanner-v1", pluginapi.Handshake.MagicCookieValue)
	}
	if pluginapi.MaxMessageSize != 64*1024*1024 {
		t.Fatalf("MaxMessageSize = %d, want 64MiB", pluginapi.MaxMessageSize)
	}
}

func TestGRPCPluginRoundTrip(t *testing.T) {
	stub := &stubScanner{
		describeResp: &scannerv1.DescribeResponse{
			Id:                   "test-scanner",
			Name:                 "Test Scanner",
			Version:              "0.1.0",
			Extensions:           []string{".tf"},
			RequiresContentMatch: false,
		},
		matchResp: &scannerv1.MatchResponse{Matched: true, Reason: "extension match"},
		scanResp: &scannerv1.ScanResponse{
			Assets: []*scannerv1.CryptoAsset{
				{
					LocalId:   "a1",
					Name:      "AES-256-GCM",
					AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
				},
			},
		},
		healthResp: &scannerv1.HealthResponse{Healthy: true, Status: "ok"},
	}

	lis := bufconn.Listen(1024 * 1024)
	t.Cleanup(func() { _ = lis.Close() })

	srv := pluginapi.NewGRPCServer(nil)
	p := &pluginapi.ScannerGRPCPlugin{Impl: stub}
	if err := p.GRPCServer(nil, srv); err != nil {
		t.Fatalf("GRPCServer() error = %v", err)
	}
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(pluginapi.MaxMessageSize),
			grpc.MaxCallSendMsgSize(pluginapi.MaxMessageSize),
		),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient() error = %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	raw, err := (&pluginapi.ScannerGRPCPlugin{}).GRPCClient(context.Background(), nil, conn)
	if err != nil {
		t.Fatalf("GRPCClient() error = %v", err)
	}
	client, ok := raw.(pluginapi.Scanner)
	if !ok {
		t.Fatalf("GRPCClient() returned %T, want pluginapi.Scanner", raw)
	}

	ctx := context.Background()
	desc, err := client.Describe(ctx, &scannerv1.DescribeRequest{})
	if err != nil || desc.GetId() != "test-scanner" {
		t.Fatalf("Describe() = (%v, %v), want id test-scanner", desc, err)
	}

	match, err := client.Match(ctx, &scannerv1.MatchRequest{RelativePath: "main.tf"})
	if err != nil || !match.GetMatched() {
		t.Fatalf("Match() = (%v, %v), want matched=true", match, err)
	}

	scan, err := client.Scan(ctx, &scannerv1.ScanRequest{RelativePath: "main.tf", Content: []byte("resource {}")})
	if err != nil || len(scan.GetAssets()) != 1 || scan.GetAssets()[0].GetName() != "AES-256-GCM" {
		t.Fatalf("Scan() = (%v, %v), want 1 asset AES-256-GCM", scan, err)
	}

	health, err := client.Health(ctx, &scannerv1.HealthRequest{})
	if err != nil || !health.GetHealthy() {
		t.Fatalf("Health() = (%v, %v), want healthy=true", health, err)
	}

	// Error propagation check.
	stub.err = errors.New("boom")
	if _, err := client.Scan(ctx, &scannerv1.ScanRequest{RelativePath: "bad.tf"}); err == nil {
		t.Fatal("Scan() expected error, got nil")
	}
}

func TestServeConfig(t *testing.T) {
	cfg := pluginapi.NewServeConfig(&stubScanner{})
	if cfg.HandshakeConfig.MagicCookieKey != pluginapi.Handshake.MagicCookieKey {
		t.Fatalf("unexpected handshake config: %+v", cfg.HandshakeConfig)
	}
	if cfg.GRPCServer == nil {
		t.Fatal("GRPCServer factory must not be nil")
	}
	v1, ok := cfg.VersionedPlugins[1]
	if !ok {
		t.Fatal("VersionedPlugins[1] missing")
	}
	if _, ok := v1[pluginapi.PluginName]; !ok {
		t.Fatalf("plugin %q missing from VersionedPlugins[1]", pluginapi.PluginName)
	}
}
