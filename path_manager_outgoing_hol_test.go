package quic

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

// TestPathManagerOutgoingNoHOLBlockingAndCancel verifies that:
//  1. A queued probe for a path without an available connection ID does not
//     head-of-line block another path that already has a connection ID.
//  2. Canceling Path.Probe removes its pending entry from pathsToProbe so it
//     neither blocks subsequent probes nor triggers spurious probes later.
//  3. SwitchToPath schedules sending so ApplyPathChanges runs promptly even on
//     an idle connection.
func TestPathManagerOutgoingNoHOLBlockingAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cid1 := protocol.ParseConnectionID([]byte{1, 1, 1, 1, 1, 1, 1, 1})
		cid2 := protocol.ParseConnectionID([]byte{2, 2, 2, 2, 2, 2, 2, 2})

		// Initially only one spare connection ID is available (assigned to p1).
		p1ID := invalidPathID
		allowP2 := false
		scheduled := 0
		pm := newPathManagerOutgoing(
			func(id pathID) (protocol.ConnectionID, bool) {
				if id == p1ID {
					return cid1, true
				}
				if allowP2 {
					return cid2, true
				}
				return protocol.ConnectionID{}, false
			},
			func(pathID) {},
			func() { scheduled++ },
		)

		tr1, tr2 := &Transport{}, &Transport{}
		p1 := pm.NewPath(tr1, time.Second, func(pathID) {})
		p1ID = p1.id
		p2 := pm.NewPath(tr2, time.Second, func(pathID) {})

		// 1. Validate p1 first so it has cid1 allocated.
		p1Done := make(chan error, 1)
		go func() { p1Done <- p1.Probe(context.Background()) }()
		synctest.Wait()
		connID, f, _, ok := pm.NextPathToProbe()
		require.True(t, ok)
		require.Equal(t, cid1, connID)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: f.Frame.(*wire.PathChallengeFrame).Data})
		synctest.Wait()
		require.NoError(t, <-p1Done)

		// 2. Start probing p2 (which has no CID available), and cancel its context.
		ctx2, cancel2 := context.WithCancel(context.Background())
		p2Done := make(chan error, 1)
		go func() { p2Done <- p2.Probe(ctx2) }()
		synctest.Wait()

		// NextPathToProbe cannot probe p2 yet (no CID).
		_, _, _, ok = pm.NextPathToProbe()
		require.False(t, ok)

		// 3. While p2 is still queued (before or after cancel), re-probing p1
		//    (which ALREADY has cid1) must NOT be head-of-line blocked by p2!
		go func() { p1Done <- p1.Probe(context.Background()) }()
		synctest.Wait()

		connID, f, tr, ok := pm.NextPathToProbe()
		require.True(t, ok, "p1 (which already has a CID) was head-of-line blocked by p2")
		require.Equal(t, cid1, connID)
		require.Same(t, tr1, tr)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: f.Frame.(*wire.PathChallengeFrame).Data})
		synctest.Wait()
		require.NoError(t, <-p1Done)

		// 4. Cancel p2's Probe; even once CIDs become available, a canceled Probe
		//    must not send spurious PATH_CHALLENGE probes.
		cancel2()
		synctest.Wait()
		require.ErrorIs(t, <-p2Done, context.Canceled)

		allowP2 = true
		_, _, _, ok = pm.NextPathToProbe()
		require.False(t, ok, "canceled Probe on p2 should not emit a PATH_CHALLENGE later")

		// 5. SwitchToPath must schedule sending so ApplyPathChanges runs promptly.
		before := scheduled
		require.NoError(t, p1.Switch())
		require.Greater(t, scheduled, before, "SwitchToPath did not call scheduleSending")
	})
}
