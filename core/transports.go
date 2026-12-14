package core

import (
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/udp"
)

// Transports provides the built-in transport table shared with internet.Transports.
// Update entries before building transport configurations or starting connections.
var Transports = map[string]internet.Transport{
	"tcp": {NewConfig: func() interface{} { return new(tcp.Config) }, Dial: tcp.Dial, Listen: tcp.ListenTCP},
	"udp": {NewConfig: func() interface{} { return new(udp.Config) }, Dial: udp.Dial, Listen: nil},
}

func init() {
	internet.Transports = Transports
}
