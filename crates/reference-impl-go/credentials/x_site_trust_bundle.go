package credentials

import (
	"bytes"
	"math"
)

const (
	maxTrustBundleBytes = 1024 * 1024
	maxTrustBundleTCs   = 64
	maxBundleTCBytes    = 64 * 1024
)

// XSiteTrustBundle is the unsigned discovery container. Its issuer and
// publication time describe the container. Each enclosed credential and any
// resulting authorization path must be verified separately.
type XSiteTrustBundle struct {
	Issuer      string
	PublishedMS uint64
	TCs         [][]byte
}

// DecodeXSiteTrustBundle reads the closed deterministic discovery schema.
func DecodeXSiteTrustBundle(wire []byte) (XSiteTrustBundle, error) {
	if len(wire) > maxTrustBundleBytes {
		return XSiteTrustBundle{}, ErrClaim
	}
	r := claimReader{wire: wire}
	r.exact(5, 4, "trust bundle")
	r.key("v")
	r.exact(0, 1, "version")
	r.key("tcs")
	count := r.head(4, maxTrustBundleTCs, "tcs")
	bundle := XSiteTrustBundle{TCs: make([][]byte, 0, count)}
	for range count {
		size := r.head(2, maxBundleTCBytes, "trust credential")
		bundle.TCs = append(bundle.TCs, bytes.Clone(r.take(int(size), "trust credential")))
	}
	r.key("issuer")
	bundle.Issuer = r.text(maxDIDBytes, "issuer")
	r.key("published_at")
	bundle.PublishedMS = r.head(0, math.MaxUint64, "published_at")
	if !validDID(bundle.Issuer) {
		r.fail("issuer")
	}
	if err := r.finish(); err != nil {
		return XSiteTrustBundle{}, err
	}
	return bundle, nil
}

// Encode returns the deterministic container bytes without changing the
// order of its enclosed credentials.
func (bundle XSiteTrustBundle) Encode() ([]byte, error) {
	if !validDID(bundle.Issuer) || len(bundle.TCs) > maxTrustBundleTCs {
		return nil, ErrClaim
	}
	wire := appendHead(appendText(appendHead(nil, 5, 4), "v"), 0, 1)
	wire = appendHead(appendText(wire, "tcs"), 4, uint64(len(bundle.TCs)))
	for _, tc := range bundle.TCs {
		if len(tc) > maxBundleTCBytes {
			return nil, ErrClaim
		}
		wire = appendBytes(wire, tc)
		if len(wire) > maxTrustBundleBytes {
			return nil, ErrClaim
		}
	}
	wire = appendText(appendText(wire, "issuer"), bundle.Issuer)
	wire = appendHead(appendText(wire, "published_at"), 0, bundle.PublishedMS)
	if len(wire) > maxTrustBundleBytes {
		return nil, ErrClaim
	}
	return wire, nil
}
