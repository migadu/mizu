package cluster

import (
	"fmt"
	"testing"
)

func TestVectorClockKeepsLocalAndKnownEntriesAtCapacity(t *testing.T) {
	const capacity = 129
	clock := NewVectorClock("local.example.test")
	clock.Increment()
	for i := range capacity - 1 {
		clock.clocks[fmt.Sprintf("mail-%d.example.test", i)] = 1
	}

	known := NewVectorClock("mail-0.example.test")
	known.Increment()
	known.Increment()
	clock.Update(known)

	joining := NewVectorClock("mail-new.example.test")
	joining.Increment()
	clock.Update(joining)

	if len(clock.clocks) != capacity {
		t.Errorf("stored %d clock entries, capacity %d", len(clock.clocks), capacity)
	}
	if got := clock.GetClock("mail-0.example.test"); got != 2 {
		t.Errorf("known peer clock = %d, want 2", got)
	}
	if got := clock.GetLocalClock(); got != 3 {
		t.Errorf("local clock = %d, want 3", got)
	}
	if got := clock.Compare(known); got != 0 {
		t.Errorf("full clock comparison = %d, want a timestamp tiebreak", got)
	}
}
