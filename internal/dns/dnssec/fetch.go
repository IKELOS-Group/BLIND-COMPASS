package dnssec

import (
	"context"
	"sync"

	"github.com/miekg/dns"
)

type flight struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	msg     *dns.Msg
	err     error
}

type sourceKey struct{}

// WithSource names where the fetches of a Validate call go. Validations share an
// in-flight fetch only when their sources are equal, so that one upstream's
// reply is never handed to a validation that must ask another. Validated cache
// entries are shared by all.
func WithSource(ctx context.Context, source string) context.Context {
	return context.WithValue(ctx, sourceKey{}, source)
}

type flightKey struct {
	source string
	cacheKey
}

// flights shares one upstream fetch among concurrent validations.
type flights struct {
	mu sync.Mutex
	m  map[flightKey]*flight
}

func (g *flights) do(ctx context.Context, k cacheKey, fetch FetchFunc) (*dns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	source, _ := ctx.Value(sourceKey{}).(string)
	key := flightKey{source, k}
	g.mu.Lock()
	f := g.m[key]
	if f == nil {
		// Detached from the first caller so that its cancellation does not
		// fail the others; cancelled when the last waiter leaves.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), FetchTimeout)
		f = &flight{done: make(chan struct{}), cancel: cancel}
		if g.m == nil {
			g.m = map[flightKey]*flight{}
		}
		g.m[key] = f
		go func() {
			defer cancel()
			f.msg, f.err = fetch(fctx, k.owner, k.rtype)
			g.mu.Lock()
			if g.m[key] == f {
				delete(g.m, key)
			}
			g.mu.Unlock()
			close(f.done)
		}()
	}
	f.waiters++
	g.mu.Unlock()

	select {
	case <-f.done:
		return f.msg, f.err
	case <-ctx.Done():
		g.mu.Lock()
		f.waiters--
		if f.waiters == 0 {
			f.cancel()
			if g.m[key] == f {
				delete(g.m, key)
			}
		}
		g.mu.Unlock()
		return nil, ctx.Err()
	}
}
