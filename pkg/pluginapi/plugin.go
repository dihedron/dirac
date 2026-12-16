// Package pluginapi defines the public Go SDK and HashiCorp go-plugin gRPC
// wiring for Diraq scanner plugins.
package pluginapi

import (
	"context"
	"fmt"

	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
	"github.com/hashicorp/go-plugin"
	"google.golang.org/grpc"
)

const (
	// PluginName is the registered go-plugin identifier for scanner plugins.
	PluginName = "scanner"

	// ProtocolVersion is the current wire protocol version.
	ProtocolVersion = 1

	// MaxMessageSize is the maximum gRPC send/receive message size (256 MiB: a 200 MiB
	// file plus Protobuf framing and sibling context files).
	MaxMessageSize = 256 * 1024 * 1024
)

// Handshake is the shared HashiCorp go-plugin handshake configuration.
var Handshake = plugin.HandshakeConfig{
	ProtocolVersion:  ProtocolVersion,
	MagicCookieKey:   "DIRAQ_PLUGIN",
	MagicCookieValue: "diraq-scanner-v1",
}

// Scanner is the Go interface implemented by scanner plugins and exposed to the
// host through the gRPC client wrapper.
type Scanner interface {
	Describe(ctx context.Context, req *scannerv1.DescribeRequest) (*scannerv1.DescribeResponse, error)
	Match(ctx context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error)
	Scan(ctx context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error)
	Health(ctx context.Context, req *scannerv1.HealthRequest) (*scannerv1.HealthResponse, error)
}

// ScannerGRPCPlugin implements plugin.GRPCPlugin for ScannerService.
type ScannerGRPCPlugin struct {
	plugin.Plugin
	Impl Scanner
}

// GRPCServer registers the Scanner implementation on the provided gRPC server.
func (p *ScannerGRPCPlugin) GRPCServer(_ *plugin.GRPCBroker, s *grpc.Server) error {
	if p.Impl == nil {
		return fmt.Errorf("pluginapi: ScannerGRPCPlugin.Impl must not be nil")
	}
	scannerv1.RegisterScannerServiceServer(s, &grpcServer{impl: p.Impl})
	return nil
}

// GRPCClient returns a Scanner backed by the given gRPC client connection.
func (p *ScannerGRPCPlugin) GRPCClient(_ context.Context, _ *plugin.GRPCBroker, c *grpc.ClientConn) (any, error) {
	return &grpcClient{client: scannerv1.NewScannerServiceClient(c)}, nil
}

// NewGRPCServer builds a gRPC server configured with Diraq's message limits.
func NewGRPCServer(opts []grpc.ServerOption) *grpc.Server {
	combined := make([]grpc.ServerOption, 0, len(opts)+2)
	combined = append(combined,
		grpc.MaxRecvMsgSize(MaxMessageSize),
		grpc.MaxSendMsgSize(MaxMessageSize),
	)
	combined = append(combined, opts...)
	return grpc.NewServer(combined...)
}

// NewServeConfig builds a plugin.ServeConfig for a scanner plugin binary.
func NewServeConfig(impl Scanner) *plugin.ServeConfig {
	return &plugin.ServeConfig{
		HandshakeConfig: Handshake,
		VersionedPlugins: map[int]plugin.PluginSet{
			ProtocolVersion: {
				PluginName: &ScannerGRPCPlugin{Impl: impl},
			},
		},
		GRPCServer: NewGRPCServer,
	}
}

// Serve runs the scanner plugin process under HashiCorp go-plugin.
func Serve(impl Scanner) {
	plugin.Serve(NewServeConfig(impl))
}

type grpcServer struct {
	scannerv1.UnimplementedScannerServiceServer
	impl Scanner
}

func (s *grpcServer) Describe(ctx context.Context, req *scannerv1.DescribeRequest) (*scannerv1.DescribeResponse, error) {
	return s.impl.Describe(ctx, req)
}

func (s *grpcServer) Match(ctx context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	return s.impl.Match(ctx, req)
}

func (s *grpcServer) Scan(ctx context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
	return s.impl.Scan(ctx, req)
}

func (s *grpcServer) Health(ctx context.Context, req *scannerv1.HealthRequest) (*scannerv1.HealthResponse, error) {
	return s.impl.Health(ctx, req)
}

type grpcClient struct {
	client scannerv1.ScannerServiceClient
}

func (c *grpcClient) Describe(ctx context.Context, req *scannerv1.DescribeRequest) (*scannerv1.DescribeResponse, error) {
	return c.client.Describe(ctx, req)
}

func (c *grpcClient) Match(ctx context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	return c.client.Match(ctx, req)
}

func (c *grpcClient) Scan(ctx context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
	return c.client.Scan(ctx, req)
}

func (c *grpcClient) Health(ctx context.Context, req *scannerv1.HealthRequest) (*scannerv1.HealthResponse, error) {
	return c.client.Health(ctx, req)
}
