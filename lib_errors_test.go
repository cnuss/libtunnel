package libtunnel_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/cnuss/libtunnel"
	"github.com/cnuss/libtunnel/v1alpha1/cloudflare/probe"
)

// TestErrGoneIsTheCauseOfAReapedTunnel pins that the façade names the sentinel
// a reaped tunnel ends with: the edge watcher cancels the tunnel with
// probe.ErrGone as the cause, Err() reports it through context.Cause, and
// errors.Is(conn.Err(), libtunnel.ErrGone) is how a caller tells a reap from
// any other failure without importing the alpha probe package.
func TestErrGoneIsTheCauseOfAReapedTunnel(t *testing.T) {
	if libtunnel.ErrGone != probe.ErrGone {
		t.Errorf("ErrGone = %v, want the probe.ErrGone sentinel", libtunnel.ErrGone)
	}
	if got, want := libtunnel.ErrGone.Error(), "tunnel is gone"; got != want {
		t.Errorf("ErrGone.Error() = %q, want %q", got, want)
	}

	tun := libtunnel.New(libtunnel.Cloudflare())
	// The cancel the edge watcher issues on a gone verdict: wrapped, the way
	// the probe answers it, with ErrGone as the cause.
	tun.Cancel(fmt.Errorf("%w: edge refused the connection: Unauthorized: Tunnel not found", probe.ErrGone))
	select {
	case <-tun.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done never delivered after Cancel(ErrGone)")
	}
	if !errors.Is(tun.Err(), libtunnel.ErrGone) {
		t.Errorf("errors.Is(Err(), ErrGone) = false, Err() = %v", tun.Err())
	}
}
