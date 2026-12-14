package credentials

const maxSiteRootPinBytes = 8 * 1024

// SiteRootPin carries an operator-provisioned Site DID and public keyset.
// Its authority comes from provisioning. The file itself is unsigned.
type SiteRootPin struct {
	SiteDID string
	Keys    KeySet
}

// DecodeSiteRootPin reads the closed deterministic trust-anchor file format.
func DecodeSiteRootPin(wire []byte) (SiteRootPin, error) {
	if len(wire) > maxSiteRootPinBytes {
		return SiteRootPin{}, ErrClaim
	}
	var pin SiteRootPin
	r := claimReader{wire: wire}
	r.exact(5, 6, "Site root pin")
	r.key("v")
	r.exact(0, 1, "version")
	r.key("mldsa")
	r.fixedBytes(pin.Keys.MLDSA[:], "mldsa")
	r.key("mlkem")
	r.fixedBytes(pin.Keys.MLKEM[:], "mlkem")
	r.key("x25519")
	r.fixedBytes(pin.Keys.X25519[:], "x25519")
	r.key("ed25519")
	r.fixedBytes(pin.Keys.Ed25519[:], "ed25519")
	r.key("site_did")
	pin.SiteDID = r.text(maxDIDBytes, "site_did")
	if !validDID(pin.SiteDID) {
		r.fail("site_did")
	}
	if err := r.finish(); err != nil {
		return SiteRootPin{}, err
	}
	return pin, nil
}

// Encode returns the canonical bytes for the current Site root pin format.
func (pin SiteRootPin) Encode() ([]byte, error) {
	if !validDID(pin.SiteDID) {
		return nil, ErrClaim
	}
	wire := appendHead(appendText(appendHead(nil, 5, 6), "v"), 0, 1)
	wire = appendBytes(appendText(wire, "mldsa"), pin.Keys.MLDSA[:])
	wire = appendBytes(appendText(wire, "mlkem"), pin.Keys.MLKEM[:])
	wire = appendBytes(appendText(wire, "x25519"), pin.Keys.X25519[:])
	wire = appendBytes(appendText(wire, "ed25519"), pin.Keys.Ed25519[:])
	return appendText(appendText(wire, "site_did"), pin.SiteDID), nil
}
