package config

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"chameth.com/centauri/v2/internal/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeConfigFrame writes a full network config protocol frame to the given connection.
func writeConfigFrame(conn net.Conn, payload []byte) error {
	if _, err := conn.Write([]byte(magicBytes)); err != nil {
		return err
	}

	version := []byte{0x00, 0x00, 0x00, protocolVersion}
	if _, err := conn.Write(version); err != nil {
		return err
	}

	length := make([]byte, 4)
	binary.BigEndian.PutUint32(length, uint32(len(payload)))
	if _, err := conn.Write(length); err != nil {
		return err
	}

	_, err := conn.Write(payload)
	return err
}

// pipeDialer connects the source to in-memory pipes, handing the server end of each to the test.
type pipeDialer struct {
	t       *testing.T
	conns   chan net.Conn
	refused atomic.Bool
	dropped atomic.Bool
}

func newPipeSource(t *testing.T) (*NetworkSource, *pipeDialer) {
	t.Helper()
	d := &pipeDialer{t: t, conns: make(chan net.Conn, 10)}
	source := NewNetworkSource("config.test:1234", nil)
	source.dial = d.dial
	return source, d
}

func (d *pipeDialer) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if d.dropped.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if d.refused.Load() {
		return nil, errors.New("connection refused")
	}
	client, server := net.Pipe()
	d.t.Cleanup(func() { _ = server.Close() })
	d.conns <- server
	return client, nil
}

func Test_NetworkSource_ConnectsAndReceivesConfig(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		assert.NoError(t, writeConfigFrame(conn, []byte(validFileConfig)))

		// Hold the connection until the source closes it.
		_, err = io.Copy(io.Discard, conn)
		assert.NoError(t, err)
	}()

	source := NewNetworkSource(listener.Addr().String(), nil)

	routesCalled := make(chan struct{})
	updateRoutes := func(_ context.Context, routes []*proxy.Route, fallback *proxy.Route) {
		assert.Len(t, routes, 1)
		assert.Equal(t, "example.com", routes[0].Domains[0])
		assert.Nil(t, fallback)
		close(routesCalled)
	}

	errChan := make(chan error, 1)
	require.NoError(t, source.Start(t.Context(), updateRoutes, errChan))

	select {
	case <-routesCalled:
	case err := <-errChan:
		t.Fatalf("Unexpected error: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("Timeout waiting for routes to be updated")
	}

	stopCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	source.Stop(stopCtx)
	require.NoError(t, stopCtx.Err(), "Stop should return once the source has finished")

	select {
	case <-serverDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop didn't close the connection")
	}
	assert.Empty(t, errChan)
}

func Test_NetworkSource_ErrorsOnInvalidMagicBytes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, d := newPipeSource(t)

		errChan := make(chan error, 1)
		require.NoError(t, source.Start(t.Context(), noopUpdater, errChan))
		defer source.Stop(t.Context())

		server := <-d.conns
		d.refused.Store(true)
		_, err := server.Write([]byte("INVALID!"))
		require.NoError(t, err)

		// Without the check, the source would wait for the rest of the frame until the initial
		// config timeout.
		time.Sleep(source.reconnectInterval)
		synctest.Wait()
		select {
		case err := <-errChan:
			require.ErrorContains(t, err, "failed to reconnect")
		default:
			t.Fatal("the source didn't reject the magic bytes straight away")
		}
	})
}

func Test_NetworkSource_ErrorsOnUnsupportedVersion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, d := newPipeSource(t)

		errChan := make(chan error, 1)
		require.NoError(t, source.Start(t.Context(), noopUpdater, errChan))
		defer source.Stop(t.Context())

		server := <-d.conns
		d.refused.Store(true)
		_, err := server.Write([]byte(magicBytes))
		require.NoError(t, err)
		_, err = server.Write([]byte{0x00, 0x00, 0x00, 0x99})
		require.NoError(t, err)

		// Without the check, the source would wait for the rest of the frame until the initial
		// config timeout.
		time.Sleep(source.reconnectInterval)
		synctest.Wait()
		select {
		case err := <-errChan:
			require.ErrorContains(t, err, "failed to reconnect")
		default:
			t.Fatal("the source didn't reject the version straight away")
		}
	})
}

func Test_NetworkSource_RequiresAddress(t *testing.T) {

	err := NewNetworkSource("", nil).Start(t.Context(), noopUpdater, make(chan error))

	assert.ErrorContains(t, err, "address must be specified")
}

func Test_NetworkSource_InitialConfigTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, d := newPipeSource(t)

		errChan := make(chan error, 1)
		require.NoError(t, source.Start(t.Context(), noopUpdater, errChan))
		defer source.Stop(t.Context())

		<-d.conns

		time.Sleep(source.initialConfigTimeout - time.Nanosecond)
		synctest.Wait()
		assert.Empty(t, d.conns, "gave up on the first connection before the timeout")

		<-d.conns

		require.ErrorContains(t, <-errChan, "failed to read config after reconnection")
	})
}

func Test_NetworkSource_InitialDialTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, d := newPipeSource(t)
		d.dropped.Store(true)

		start := time.Now()
		err := source.Start(t.Context(), noopUpdater, make(chan error, 1))

		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, source.initialConfigTimeout, time.Since(start))
	})
}

func Test_NetworkSource_ReconnectDialTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, d := newPipeSource(t)

		errChan := make(chan error, 1)
		require.NoError(t, source.Start(t.Context(), noopUpdater, errChan))
		defer source.Stop(t.Context())

		first := <-d.conns
		// Pipes refuse deadlines once closed, so let the source start reading first.
		synctest.Wait()
		d.dropped.Store(true)
		start := time.Now()
		require.NoError(t, first.Close())

		err := <-errChan
		require.ErrorContains(t, err, "failed to reconnect")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, source.reconnectInterval+source.initialConfigTimeout, time.Since(start))
	})
}

func Test_NetworkSource_StopCancelsReconnectDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, d := newPipeSource(t)

		errChan := make(chan error, 1)
		require.NoError(t, source.Start(t.Context(), noopUpdater, errChan))

		first := <-d.conns
		// Pipes refuse deadlines once closed, so let the source start reading first.
		synctest.Wait()
		d.dropped.Store(true)
		require.NoError(t, first.Close())
		time.Sleep(source.reconnectInterval)
		synctest.Wait()

		start := time.Now()
		source.Stop(t.Context())
		assert.Zero(t, time.Since(start), "Stop waited for the dial to time out")
		assert.Empty(t, errChan)
	})
}

func Test_NetworkSource_AppliesConfigAfterReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, d := newPipeSource(t)

		updates := make(chan []*proxy.Route, 1)
		updateRoutes := func(_ context.Context, routes []*proxy.Route, _ *proxy.Route) {
			updates <- routes
		}

		errChan := make(chan error, 1)
		require.NoError(t, source.Start(t.Context(), updateRoutes, errChan))
		defer source.Stop(t.Context())

		first := <-d.conns
		require.NoError(t, writeConfigFrame(first, []byte(validFileConfig)))
		assert.Len(t, <-updates, 1)
		// Pipes refuse deadlines once closed, so let the source go back to reading first.
		synctest.Wait()
		require.NoError(t, first.Close())

		second := <-d.conns
		require.NoError(
			t,
			writeConfigFrame(second, []byte(validFileConfig+"route other.com\n    upstream 127.0.0.1:8081\n")),
		)
		assert.Len(t, <-updates, 2)

		synctest.Wait()
		assert.Empty(t, errChan)
	})
}

func Test_NetworkSource_StopClosesReconnectedConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, d := newPipeSource(t)

		errChan := make(chan error, 1)
		require.NoError(t, source.Start(t.Context(), noopUpdater, errChan))

		first := <-d.conns
		// Pipes refuse deadlines once closed, so let the source start reading first.
		synctest.Wait()
		require.NoError(t, first.Close())

		second := <-d.conns
		synctest.Wait()

		source.Stop(t.Context())

		_, err := second.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF, "reconnected connection should be closed by Stop")
		assert.Empty(t, errChan)
	})
}

func Test_NetworkSource_StopDuringReconnectDoesNotConnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, d := newPipeSource(t)

		errChan := make(chan error, 1)
		require.NoError(t, source.Start(t.Context(), noopUpdater, errChan))

		first := <-d.conns
		// Pipes refuse deadlines once closed, so let the source start reading first.
		synctest.Wait()
		require.NoError(t, first.Close())

		// Once everything is blocked, the source can only be waiting to reconnect.
		synctest.Wait()
		require.Empty(t, d.conns)

		source.Stop(t.Context())

		time.Sleep(2 * source.reconnectInterval)
		synctest.Wait()
		assert.Empty(t, d.conns, "source reconnected after being stopped")
		assert.Empty(t, errChan)
	})
}
