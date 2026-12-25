package service

import (
	"time"

	"github.com/edgar4/inkless/storage"
)

const (
	maxSignerSessions = 10
	maxSignerSends    = 10
	maxSignerFails    = 10
	// signerLimitsReset is how long after a signer's last counted activity
	// their counters start again from zero.
	signerLimitsReset = 24 * time.Hour
)

var errSignerLocked = errf(423, "signer_locked", "this signer is locked after too many wrong codes")

// signerOf returns the signer ref of r, or nil. The signer's counters span
// all of their sessions, so a fresh session does not reset them; they read
// as zero once signerLimitsReset has passed since they last grew. A caller
// that changes one sets CountedAt and writes r with UpdateRequest, so
// concurrent changes conflict instead of losing an increment.
func signerOf(r *storage.Request, ref string, now time.Time) *storage.Signer {
	for i := range r.Signers {
		sg := &r.Signers[i]
		if sg.Ref != ref {
			continue
		}
		if sg.CountedAt != nil && !now.Before(sg.CountedAt.Add(signerLimitsReset)) {
			sg.Opens, sg.Sends, sg.Fails = 0, 0, 0
		}
		return sg
	}
	return nil
}
