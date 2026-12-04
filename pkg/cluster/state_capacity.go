package cluster

const maxTrackedPeers = 64

// PeerStateCapacity allows twice the current membership for state retained
// during a rejoin, with a small floor for startup and a hard memory ceiling.
func PeerStateCapacity(members int) int {
	return 2 * min(max(members, 4), maxTrackedPeers/2)
}
