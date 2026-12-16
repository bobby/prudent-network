package credentials

import "crypto/sha256"

// StatusCatalogueID identifies a provisioned bucket and sequence namespace.
type StatusCatalogueID [32]byte

func (catalogue StatusCatalogueID) bind(issuer string) ([64]byte, error) {
	var binding [64]byte
	if catalogue == (StatusCatalogueID{}) || !validDID(issuer) {
		return binding, ErrClaim
	}
	site := sha256.Sum256([]byte(issuer))
	copy(binding[:32], site[:])
	copy(binding[32:], catalogue[:])
	return binding, nil
}
