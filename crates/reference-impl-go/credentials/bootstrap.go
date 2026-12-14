package credentials

import (
	"errors"
	"math"
	"net/netip"
	"slices"
	"strconv"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const (
	maxBootstrapListBytes    = 64 * 1024
	maxBootstrapPeers        = 256
	maxBootstrapAddresses    = 8
	maxBootstrapAddressBytes = 64
	maxBootstrapCommentBytes = 256
)

var (
	ErrBootstrapNetwork = errors.New("bootstrap list names another network")
	ErrBootstrapScope   = errors.New("bootstrap signer lacks mesh.bootstrap")
)

type BootstrapPeer struct {
	Thumbprint [32]byte
	Addresses  []netip.AddrPort
	Comment    *string
}

type BootstrapList struct {
	NetworkGID                [5]byte
	ValidFromMS, ValidUntilMS uint64
	Peers                     []BootstrapPeer
}

// DecodeBootstrapList checks the bounded deterministic inner list. A caller
// using network-supplied data must also verify the signed wrapper.
func DecodeBootstrapList(wire []byte) (BootstrapList, error) {
	if len(wire) > maxBootstrapListBytes {
		return BootstrapList{}, errCarrierBounds
	}
	r := claimReader{wire: wire}
	r.exact(5, 5, "bootstrap list")
	r.key("v")
	r.exact(0, 1, "version")
	r.key("peers")
	count := r.head(4, maxBootstrapPeers, "peers")
	var list BootstrapList
	for range count {
		list.Peers = append(list.Peers, decodeBootstrapPeer(&r))
	}
	r.key("valid_from")
	list.ValidFromMS = r.head(0, math.MaxUint64, "valid_from")
	r.key("network_gid")
	r.fixedBytes(list.NetworkGID[:], "network_gid")
	r.key("valid_until")
	list.ValidUntilMS = r.head(0, math.MaxUint64, "valid_until")
	if err := r.finish(); err != nil {
		return BootstrapList{}, err
	}
	if list.ValidUntilMS <= list.ValidFromMS {
		return BootstrapList{}, ErrTime
	}
	return list, nil
}

func decodeBootstrapPeer(r *claimReader) BootstrapPeer {
	var peer BootstrapPeer
	fields := r.head(5, 3, "peer")
	if fields < 2 {
		r.fail("peer fields")
	}
	if fields == 3 {
		r.key("comment")
		comment := r.text(maxBootstrapCommentBytes, "comment")
		if comment == "" {
			r.fail("comment")
		}
		peer.Comment = &comment
	}
	r.key("addresses")
	count := r.head(4, maxBootstrapAddresses, "addresses")
	if count == 0 {
		r.fail("addresses")
	}
	for range count {
		text := r.text(maxBootstrapAddressBytes, "address")
		address, err := netip.ParseAddrPort(text)
		if err != nil {
			r.fail("address")
			continue
		}
		address, err = normalizeBootstrapAddress(address)
		if err != nil {
			r.fail("address zone")
			continue
		}
		peer.Addresses = append(peer.Addresses, address)
	}
	r.key("thumbprint")
	r.fixedBytes(peer.Thumbprint[:], "thumbprint")
	return peer
}

func normalizeBootstrapAddress(address netip.AddrPort) (netip.AddrPort, error) {
	host := address.Addr()
	if !host.IsValid() {
		return netip.AddrPort{}, ErrClaim
	}
	zone := host.Zone()
	if zone == "" {
		return address, nil
	}
	numeric, err := strconv.ParseUint(zone, 10, 32)
	if err != nil {
		return netip.AddrPort{}, ErrClaim
	}
	zone = ""
	if numeric != 0 {
		zone = strconv.FormatUint(numeric, 10)
	}
	return netip.AddrPortFrom(host.WithZone(zone), address.Port()), nil
}

func (list BootstrapList) Encode() ([]byte, error) {
	if list.ValidUntilMS <= list.ValidFromMS {
		return nil, ErrTime
	}
	if len(list.Peers) > maxBootstrapPeers {
		return nil, errCarrierBounds
	}
	wire := appendHead(appendText(appendHead(nil, 5, 5), "v"), 0, 1)
	wire = appendHead(appendText(wire, "peers"), 4, uint64(len(list.Peers)))
	for _, peer := range list.Peers {
		if len(peer.Addresses) == 0 || len(peer.Addresses) > maxBootstrapAddresses {
			return nil, errCarrierBounds
		}
		if peer.Comment != nil {
			if *peer.Comment == "" || !validText(*peer.Comment, maxBootstrapCommentBytes) {
				return nil, ErrClaim
			}
			wire = appendText(appendText(appendHead(wire, 5, 3), "comment"), *peer.Comment)
		} else {
			wire = appendHead(wire, 5, 2)
		}
		wire = appendHead(appendText(wire, "addresses"), 4, uint64(len(peer.Addresses)))
		for _, address := range peer.Addresses {
			normalized, err := normalizeBootstrapAddress(address)
			if err != nil {
				return nil, err
			}
			text := normalized.String()
			if len(text) > maxBootstrapAddressBytes {
				return nil, errCarrierBounds
			}
			wire = appendText(wire, text)
		}
		wire = appendBytes(appendText(wire, "thumbprint"), peer.Thumbprint[:])
		if len(wire) > maxBootstrapListBytes {
			return nil, errCarrierBounds
		}
	}
	wire = appendHead(appendText(wire, "valid_from"), 0, list.ValidFromMS)
	wire = appendBytes(appendText(wire, "network_gid"), list.NetworkGID[:])
	wire = appendHead(appendText(wire, "valid_until"), 0, list.ValidUntilMS)
	if len(wire) > maxBootstrapListBytes {
		return nil, errCarrierBounds
	}
	return wire, nil
}

type VerifiedBootstrapList struct {
	List         BootstrapList
	ValidUntilMS uint64
}

// VerifySignedBootstrap checks the signer's admitted scope and signed list,
// then binds the result to the requested network and original authority window.
func (v *MembershipVerifier) VerifySignedBootstrap(wire []byte, expectedNetwork [5]byte,
	sources MembershipSources, nowMS uint64) (VerifiedBootstrapList, error) {
	signed, err := DecodeSignedBootstrap(wire)
	if err != nil {
		return VerifiedBootstrapList{}, err
	}
	member, err := v.verifyPresentation(Presentation{Member: signed.Signer, Chain: signed.Chain, Groups: signed.Groups},
		nil, sources, nowMS)
	if err != nil {
		return VerifiedBootstrapList{}, err
	}
	if !slices.Contains(member.Scopes, "mesh.bootstrap") {
		return VerifiedBootstrapList{}, ErrBootstrapScope
	}
	env, err := cose.Decode(signed.Envelope, cose.Hybrid44, maxBootstrapCOSE)
	if err != nil {
		return VerifiedBootstrapList{}, err
	}
	if err := env.Verify("bootstrap-list", nil, member.Member.Keys.Ed25519[:], member.Member.Keys.MLDSA[:]); err != nil {
		return VerifiedBootstrapList{}, err
	}
	list, err := DecodeBootstrapList(env.Payload)
	if err != nil {
		return VerifiedBootstrapList{}, err
	}
	if nowMS < list.ValidFromMS || nowMS >= list.ValidUntilMS {
		return VerifiedBootstrapList{}, ErrTime
	}
	if list.NetworkGID != expectedNetwork {
		return VerifiedBootstrapList{}, ErrBootstrapNetwork
	}
	if err := member.CheckTime(nowMS); err != nil {
		return VerifiedBootstrapList{}, err
	}
	return VerifiedBootstrapList{List: list, ValidUntilMS: min(list.ValidUntilMS, member.ValidUntilMS)}, nil
}
