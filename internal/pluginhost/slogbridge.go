package pluginhost

import (
	"context"
	"io"
	"log"
	"log/slog"

	"github.com/hashicorp/go-hclog"
)

// slogBridge adapts a caller-supplied log/slog.Logger to hclog.Logger so
// HashiCorp go-plugin logs flow through Dirac's structured logging pipeline.
type slogBridge struct {
	logger *slog.Logger
	name   string
	level  hclog.Level
}

func newSlogBridge(logger *slog.Logger, pluginID string) hclog.Logger {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &slogBridge{
		logger: logger.With("plugin_id", pluginID),
		name:   pluginID,
		level:  hclog.Info,
	}
}

func (b *slogBridge) Log(level hclog.Level, msg string, args ...any) {
	if level < b.level {
		return
	}
	b.logger.Log(context.Background(), toSlogLevel(level), msg, args...)
}

func (b *slogBridge) Trace(msg string, args ...any) { b.Log(hclog.Trace, msg, args...) }
func (b *slogBridge) Debug(msg string, args ...any) { b.Log(hclog.Debug, msg, args...) }
func (b *slogBridge) Info(msg string, args ...any)  { b.Log(hclog.Info, msg, args...) }
func (b *slogBridge) Warn(msg string, args ...any)  { b.Log(hclog.Warn, msg, args...) }
func (b *slogBridge) Error(msg string, args ...any) { b.Log(hclog.Error, msg, args...) }

func (b *slogBridge) IsTrace() bool { return b.level <= hclog.Trace }
func (b *slogBridge) IsDebug() bool { return b.level <= hclog.Debug }
func (b *slogBridge) IsInfo() bool  { return b.level <= hclog.Info }
func (b *slogBridge) IsWarn() bool  { return b.level <= hclog.Warn }
func (b *slogBridge) IsError() bool { return b.level <= hclog.Error }

func (b *slogBridge) ImpliedArgs() []any { return nil }

func (b *slogBridge) With(args ...any) hclog.Logger {
	return &slogBridge{
		logger: b.logger.With(args...),
		name:   b.name,
		level:  b.level,
	}
}

func (b *slogBridge) Name() string { return b.name }

func (b *slogBridge) Named(name string) hclog.Logger {
	next := name
	if b.name != "" {
		next = b.name + "." + name
	}
	return &slogBridge{
		logger: b.logger.With("component", next),
		name:   next,
		level:  b.level,
	}
}

func (b *slogBridge) ResetNamed(name string) hclog.Logger {
	return &slogBridge{
		logger: b.logger.With("component", name),
		name:   name,
		level:  b.level,
	}
}

func (b *slogBridge) SetLevel(level hclog.Level) { b.level = level }
func (b *slogBridge) GetLevel() hclog.Level      { return b.level }

func (b *slogBridge) StandardLogger(_ *hclog.StandardLoggerOptions) *log.Logger {
	return slog.NewLogLogger(b.logger.Handler(), slog.LevelInfo)
}

func (b *slogBridge) StandardWriter(_ *hclog.StandardLoggerOptions) io.Writer {
	return io.Discard
}

func toSlogLevel(l hclog.Level) slog.Level {
	switch l {
	case hclog.Trace, hclog.Debug:
		return slog.LevelDebug
	case hclog.Info:
		return slog.LevelInfo
	case hclog.Warn:
		return slog.LevelWarn
	case hclog.Error:
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
