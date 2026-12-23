package engine

import (
	"context"
	"errors"

	"github.com/ableinc/netwatch/internal/store"
)

// write is a request to the writer: a batch, clearing the database if clear is
// set, or else to delete what is past its retention.
type write struct {
	batch *store.Batch
	clear chan<- error
}

// Clear deletes all monitoring data, stored and in memory, and starts over as on
// a new network. Settings and recordings stay. Connections that go on and
// devices that are still there show up again with their next packet.
func (e *Engine) Clear(ctx context.Context) error {
	done := make(chan error, 1)
	select {
	case e.clears <- done:
	case <-e.ended: // nobody else uses the state any more
		e.clearMu.Lock()
		defer e.clearMu.Unlock()
		e.forget()
		return e.clearStore(ctx, done)
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// forget drops everything learned from traffic. It runs in the brain. Workers
// may have sent messages that are still queued; the epoch tells them apart.
func (e *Engine) forget() {
	epoch := e.epoch.Add(1)
	for _, w := range e.workers {
		w.mu.Lock()
		w.table.Clear()
		clear(w.touched)
		clear(w.kept)
		w.waiting, w.epoch = 0, epoch
		w.mu.Unlock()
	}
	e.registry.Clear()
	e.rules.Reset(e.now)
	e.pending, e.content = newBatch(), 0
}

// clearStore empties the database and reports to done before the slower part,
// which frees the space. It runs in the writer, after all earlier batches.
func (e *Engine) clearStore(ctx context.Context, done chan<- error) error {
	err := e.opts.Store.Clear(ctx, startedKey, countriesKey)
	done <- err
	if err != nil {
		e.log.Error("clearing the database", "err", err)
		return err
	}
	e.log.Info("all monitoring data was cleared")
	if err := e.opts.Store.Compact(ctx); err != nil && !errors.Is(err, context.Canceled) {
		e.log.Warn("compacting the database", "err", err)
	}
	return nil
}
