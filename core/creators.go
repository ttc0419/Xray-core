package core

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/socks"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"google.golang.org/protobuf/proto"
)

// Creator decodes configuration into a fresh message from NewConfig and passes it to Build.
type Creator[T, D any] struct {
	NewConfig func() proto.Message
	Build     func(context.Context, proto.Message, D) (T, error)
}

type (
	ProxyInboundCreator  = Creator[proxy.Inbound, proxy.Dependencies]
	ProxyOutboundCreator = Creator[proxy.Outbound, proxy.Dependencies]
)

// ProxyInbounds maps protobuf message names to inbound creators. Update it before creating instances or handlers.
var ProxyInbounds = map[string]ProxyInboundCreator{
	serial.GetMessageType((*dokodemo.Config)(nil)):     inboundCreator(dokodemo.New),
	serial.GetMessageType((*http.ServerConfig)(nil)):   inboundCreator(http.NewServer),
	serial.GetMessageType((*socks.ServerConfig)(nil)):  inboundCreator(socks.NewServer),
	serial.GetMessageType((*vlessinbound.Config)(nil)): inboundCreator(vlessinbound.NewFromConfig),
}

// ProxyOutbounds maps protobuf message names to outbound creators. Update it before creating instances or handlers.
var ProxyOutbounds = map[string]ProxyOutboundCreator{
	serial.GetMessageType((*dns.Config)(nil)):           outboundCreator(dns.New),
	serial.GetMessageType((*freedom.Config)(nil)):       outboundCreator(freedom.New),
	serial.GetMessageType((*http.ClientConfig)(nil)):    outboundCreator(http.NewClient),
	serial.GetMessageType((*socks.ClientConfig)(nil)):   outboundCreator(socks.NewClient),
	serial.GetMessageType((*vlessoutbound.Config)(nil)): outboundCreator(vlessoutbound.New),
}

func typedCreator[T, D, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P, D) (T, error)) Creator[T, D] {
	return Creator[T, D]{
		NewConfig: func() proto.Message { return P(new(C)) },
		Build: func(ctx context.Context, config proto.Message, deps D) (T, error) {
			return build(ctx, config.(P), deps)
		},
	}
}

func inboundCreator[T proxy.Inbound, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P) (T, error)) ProxyInboundCreator {
	return typedCreator(func(ctx context.Context, config P, deps proxy.Dependencies) (proxy.Inbound, error) {
		return build(proxy.ContextWithDependencies(ctx, deps), config)
	})
}

func outboundCreator[T proxy.Outbound, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P) (T, error)) ProxyOutboundCreator {
	return typedCreator(func(ctx context.Context, config P, deps proxy.Dependencies) (proxy.Outbound, error) {
		return build(proxy.ContextWithDependencies(ctx, deps), config)
	})
}

func buildFromConfig[T, D any](ctx context.Context, message *serial.TypedMessage, deps D, creators map[string]Creator[T, D], kind string) (T, proto.Message, error) {
	var zero T
	if message == nil {
		return zero, nil, errors.New("missing ", kind, " configuration")
	}
	creator, ok := creators[message.Type]
	if !ok {
		return zero, nil, errors.New("unsupported ", kind, " configuration: ", message.Type)
	}
	config := creator.NewConfig()
	if err := proto.Unmarshal(message.Value, config); err != nil {
		return zero, nil, errors.New("failed to decode ", kind, " configuration: ", message.Type).Base(err)
	}
	result, err := creator.Build(ctx, config, deps)
	return result, config, err
}

// NewInboundProxy builds an inbound using ProxyInbounds and returns its decoded configuration.
func NewInboundProxy(ctx context.Context, message *serial.TypedMessage, deps proxy.Dependencies) (proxy.Inbound, proto.Message, error) {
	return buildFromConfig(ctx, message, deps, ProxyInbounds, "inbound proxy")
}

// NewOutboundProxy builds an outbound using ProxyOutbounds and returns its decoded configuration.
func NewOutboundProxy(ctx context.Context, message *serial.TypedMessage, deps proxy.Dependencies) (proxy.Outbound, proto.Message, error) {
	return buildFromConfig(ctx, message, deps, ProxyOutbounds, "outbound proxy")
}
