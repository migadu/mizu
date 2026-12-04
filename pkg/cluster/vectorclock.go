package cluster

import (
	"encoding/json"
	"sync"
)

// Allow extra history beyond the live peer budget and keep a local slot.
const maxVectorClockEntries = 2*maxTrackedPeers + 1

// VectorClock implements a vector clock for distributed conflict resolution
// Each node maintains a logical clock that increments on local events and
// merges with clocks from remote nodes to establish causality relationships
type VectorClock struct {
	mu      sync.RWMutex
	clocks  map[string]uint64 // nodeID -> clock value
	localID string            // This node's ID
}

// NewVectorClock creates a new vector clock for the given node ID
func NewVectorClock(nodeID string) *VectorClock {
	return &VectorClock{
		clocks:  make(map[string]uint64),
		localID: nodeID,
	}
}

// Increment increments the local node's clock
func (vc *VectorClock) Increment() {
	vc.mu.Lock()
	defer vc.mu.Unlock()
	vc.clocks[vc.localID]++
}

// snapshot returns a copy of the clock map taken under a read lock. Callers use
// this to avoid holding two VectorClock locks at once (which risks an AB/BA
// deadlock when two clocks are merged/compared against each other concurrently).
func (vc *VectorClock) snapshot() map[string]uint64 {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	out := make(map[string]uint64, len(vc.clocks))
	for nodeID, clock := range vc.clocks {
		out[nodeID] = clock
	}
	return out
}

// Update updates the clock with a remote clock, taking the maximum of each entry
func (vc *VectorClock) Update(remote *VectorClock) {
	if remote == nil {
		return
	}

	// Snapshot the remote under its own lock and release it before locking our
	// own. Holding both locks simultaneously deadlocks when two clocks update
	// each other concurrently (A.Update(B) waits on B while B.Update(A) waits on A).
	remoteClocks := remote.snapshot()

	vc.mu.Lock()
	defer vc.mu.Unlock()

	if vc.clocks == nil {
		vc.clocks = make(map[string]uint64)
	}

	// Reserve room for the local clock even if it has yet to be incremented.
	if _, exists := vc.clocks[vc.localID]; !exists {
		vc.clocks[vc.localID] = 0
	}
	for nodeID, remoteClock := range remoteClocks {
		localClock, exists := vc.clocks[nodeID]
		if !exists && len(vc.clocks) >= maxVectorClockEntries {
			continue
		}
		if !exists || remoteClock > localClock {
			vc.clocks[nodeID] = remoteClock
		}
	}

	// Increment our own clock after merging
	vc.clocks[vc.localID]++
}

// Compare compares two vector clocks and returns the relationship
// Returns:
//   - 1 if vc happened after other (vc > other)
//   - -1 if vc happened before other (vc < other)
//   - 0 if the clocks are concurrent, equal, or capacity prevents a comparison
func (vc *VectorClock) Compare(other *VectorClock) int {
	if other == nil {
		return 1
	}

	// Snapshot both clocks independently rather than holding both locks at once
	// (see snapshot()), which avoids an AB/BA deadlock under concurrent access.
	vcClocks := vc.snapshot()
	otherClocks := other.snapshot()

	// A full clock can have omitted history. Let callers use their existing
	// tiebreaker instead of claiming a causal order from partial entries.
	if len(vcClocks) >= maxVectorClockEntries || len(otherClocks) >= maxVectorClockEntries {
		return 0
	}

	// Collect all node IDs from both clocks
	allNodes := make(map[string]bool)
	for nodeID := range vcClocks {
		allNodes[nodeID] = true
	}
	for nodeID := range otherClocks {
		allNodes[nodeID] = true
	}

	greater := false
	less := false

	for nodeID := range allNodes {
		vcClock := vcClocks[nodeID]
		otherClock := otherClocks[nodeID]

		if vcClock > otherClock {
			greater = true
		} else if vcClock < otherClock {
			less = true
		}
	}

	// If all entries are greater or equal, and at least one is greater
	if greater && !less {
		return 1 // vc > other (vc happened after)
	}
	// If all entries are less or equal, and at least one is less
	if less && !greater {
		return -1 // vc < other (vc happened before)
	}
	// Otherwise, clocks are concurrent
	return 0 // vc || other (concurrent)
}

// HappenedBefore returns true if this clock happened before the other
func (vc *VectorClock) HappenedBefore(other *VectorClock) bool {
	return vc.Compare(other) == -1
}

// HappenedAfter returns true if this clock happened after the other
func (vc *VectorClock) HappenedAfter(other *VectorClock) bool {
	return vc.Compare(other) == 1
}

// IsConcurrent returns true if this clock is concurrent with the other
func (vc *VectorClock) IsConcurrent(other *VectorClock) bool {
	return vc.Compare(other) == 0
}

// Copy creates a deep copy of the vector clock
func (vc *VectorClock) Copy() *VectorClock {
	vc.mu.RLock()
	defer vc.mu.RUnlock()

	clocks := make(map[string]uint64, len(vc.clocks))
	for nodeID, clock := range vc.clocks {
		clocks[nodeID] = clock
	}

	return &VectorClock{
		clocks:  clocks,
		localID: vc.localID,
	}
}

// MarshalJSON implements json.Marshaler
func (vc *VectorClock) MarshalJSON() ([]byte, error) {
	vc.mu.RLock()
	defer vc.mu.RUnlock()

	return json.Marshal(map[string]interface{}{
		"clocks":   vc.clocks,
		"local_id": vc.localID,
	})
}

// UnmarshalJSON implements json.Unmarshaler
func (vc *VectorClock) UnmarshalJSON(data []byte) error {
	var tmp struct {
		Clocks  map[string]uint64 `json:"clocks"`
		LocalID string            `json:"local_id"`
	}

	if err := json.Unmarshal(data, &tmp); err != nil {
		return err
	}

	// A missing or null "clocks" field unmarshals to a nil map; guard against it
	// so a later Increment/Update (which assigns into the map) cannot panic.
	if tmp.Clocks == nil {
		tmp.Clocks = make(map[string]uint64)
	} else if len(tmp.Clocks) >= maxVectorClockEntries {
		bounded := make(map[string]uint64, maxVectorClockEntries)
		bounded[tmp.LocalID] = tmp.Clocks[tmp.LocalID]
		for id, value := range tmp.Clocks {
			if len(bounded) >= maxVectorClockEntries {
				break
			}
			bounded[id] = value
		}
		tmp.Clocks = bounded
	}

	vc.mu.Lock()
	defer vc.mu.Unlock()

	vc.clocks = tmp.Clocks
	vc.localID = tmp.LocalID

	return nil
}

// GetClock returns the clock value for a specific node
func (vc *VectorClock) GetClock(nodeID string) uint64 {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return vc.clocks[nodeID]
}

// GetLocalClock returns the clock value for the local node
func (vc *VectorClock) GetLocalClock() uint64 {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return vc.clocks[vc.localID]
}

// String returns a string representation of the vector clock
func (vc *VectorClock) String() string {
	vc.mu.RLock()
	defer vc.mu.RUnlock()

	data, _ := json.Marshal(vc.clocks)
	return string(data)
}
