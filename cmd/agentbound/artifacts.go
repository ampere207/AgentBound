package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

type artifactStore interface {
	put(context.Context, string, storedFlowData) error
	get(context.Context, []string) ([]storedFlowData, error)
}

var (
	errArtifactCapacity = &flowDenial{http.StatusServiceUnavailable, "artifact_capacity"}
	errArtifactStore    = &flowDenial{http.StatusServiceUnavailable, "artifact_store_unavailable"}
)

type memoryArtifacts struct {
	mu    sync.Mutex
	items map[string]storedFlowData
}

func (m *memoryArtifacts) put(ctx context.Context, id string, data storedFlowData) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	for key, item := range m.items {
		if !now.Before(item.data.expires) {
			delete(m.items, key)
		}
	}
	if len(m.items) >= maxFlowArtifacts {
		return errArtifactCapacity
	}
	if _, exists := m.items[id]; exists {
		return errors.New("artifact identifier collision")
	}
	m.items[id] = data
	return nil
}

func (m *memoryArtifacts) get(ctx context.Context, ids []string) ([]storedFlowData, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result := make([]storedFlowData, 0, len(ids))
	for _, id := range ids {
		item, ok := m.items[id]
		if !ok {
			return nil, errProvenance
		}
		result = append(result, item)
	}
	return result, nil
}
