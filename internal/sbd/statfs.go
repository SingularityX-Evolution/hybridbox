package sbd

// Linux reports available blocks in fragments when a fragment size is known.
func blockUnit(frsize, bsize int64) int64 {
	if frsize > 0 {
		return frsize
	}
	return bsize
}

func availableBytes(bavail, unit int64) uint64 {
	if bavail <= 0 || unit <= 0 {
		return 0
	}
	if uint64(bavail) > ^uint64(0)/uint64(unit) {
		return ^uint64(0)
	}
	return uint64(bavail) * uint64(unit)
}
