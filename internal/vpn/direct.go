package vpn

import (
	"context"
	"net"

	"blind-compass/internal/model"
)

const directID = "direct"

// directDialer is the only host-network dialer. New constructs it solely when
// --allow-direct-egress was set at startup; nothing else may create one.
type directDialer struct{}

func (directDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := parseTarget(network, address)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	return d.DialContext(ctx, network, ap.String())
}

func (directDialer) Info() model.TunnelInfo {
	return model.TunnelInfo{ID: directID, Name: directID, Operator: directID, MTU: 1500, Direct: true}
}
