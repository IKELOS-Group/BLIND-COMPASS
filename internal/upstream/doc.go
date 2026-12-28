// Package upstream resolves queries over Anonymized DNSCrypt and Oblivious DoH
// routes that are reachable only through a VPN tunnel.
//
// Every socket is opened with a model.TunnelDialer. There is no path that skips
// the relay in 3-hop mode and no path that uses the host network or resolver.
package upstream
