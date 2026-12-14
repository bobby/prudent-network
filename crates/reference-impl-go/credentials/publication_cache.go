package credentials

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"errors"
	"sync"
)

const (
	maxPublicationCacheAgeMS = 30 * 24 * 60 * 60 * 1000
	maxPublicationSites      = 256
)

var ErrPublicationCache = errors.New("invalid or unavailable publication cache")

type sitePublication struct {
	did         string
	latestPull  uint64
	observation *publicationObservation
}

type publicationObservation struct {
	startedAt uint64
	digests   map[[32]byte]struct{}
}

// PublicationCache stores exact carrier digests received from one
// provisioned bundle source. Authority checks remain independent.
type PublicationCache struct {
	source   TrustBundleSource
	ageMS    uint64
	mu       sync.Mutex
	nextPull uint64
	lru      list.List
	sites    map[string]*list.Element
}

func NewPublicationCache(source TrustBundleSource, ageMS uint64) (*PublicationCache, error) {
	if source == nil || ageMS == 0 || ageMS > maxPublicationCacheAgeMS {
		return nil, ErrPublicationCache
	}
	return &PublicationCache{source: source, ageMS: ageMS, sites: make(map[string]*list.Element)}, nil
}

func (c *PublicationCache) cachedMatch(did string, carrier []byte, now uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	item := c.sites[did]
	if item != nil {
		c.lru.MoveToFront(item)
	}
	return c.cachedMatchLocked(item, carrier, now)
}

func (c *PublicationCache) firstMissing(issuers []string, carriers [][]byte, now uint64) (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, issuer := range issuers {
		if !c.cachedMatchLocked(c.sites[issuer], carriers[i], now) {
			return i, true
		}
	}
	return 0, false
}

func (c *PublicationCache) cachedMatchLocked(item *list.Element, carrier []byte, now uint64) bool {
	if item == nil {
		return false
	}
	observation := item.Value.(*sitePublication).observation
	if observation == nil || now < observation.startedAt || now-observation.startedAt >= c.ageMS {
		return false
	}
	_, present := observation.digests[sha256.Sum256(carrier)]
	return present
}

func (c *PublicationCache) pull(ctx context.Context, did string, carrier []byte, now uint64) (bool, error) {
	c.mu.Lock()
	c.nextPull++
	pull := c.nextPull
	if item := c.sites[did]; item != nil {
		item.Value.(*sitePublication).latestPull = pull
		c.lru.MoveToFront(item)
	} else {
		if c.lru.Len() == maxPublicationSites {
			last := c.lru.Back()
			delete(c.sites, last.Value.(*sitePublication).did)
			c.lru.Remove(last)
		}
		c.sites[did] = c.lru.PushFront(&sitePublication{did: did, latestPull: pull})
	}
	c.mu.Unlock()

	bundle, err := c.source.FetchTrustBundle(ctx, did)
	c.mu.Lock()
	defer c.mu.Unlock()
	item := c.sites[did]
	if item == nil || item.Value.(*sitePublication).latestPull != pull {
		return false, ErrPublicationCache
	}
	site := item.Value.(*sitePublication)
	if err != nil {
		if !errors.Is(err, ErrPublicationUnavailable) {
			site.observation = nil
		}
		return false, err
	}
	if !validPublication(bundle, did) {
		site.observation = nil
		return false, nil
	}
	digests := make(map[[32]byte]struct{}, len(bundle.TCs))
	for _, published := range bundle.TCs {
		digests[sha256.Sum256(published)] = struct{}{}
	}
	site.observation = &publicationObservation{startedAt: now, digests: digests}
	_, found := digests[sha256.Sum256(carrier)]
	return found, nil
}

func matchesPublication(bundle XSiteTrustBundle, did string, carrier []byte) bool {
	if !validPublication(bundle, did) {
		return false
	}
	for _, published := range bundle.TCs {
		if bytes.Equal(published, carrier) {
			return true
		}
	}
	return false
}

func validPublication(bundle XSiteTrustBundle, did string) bool {
	if bundle.Issuer != did || len(bundle.TCs) > maxTrustBundleTCs {
		return false
	}
	total := 0
	for _, carrier := range bundle.TCs {
		if len(carrier) > maxBundleTCBytes {
			return false
		}
		total += len(carrier)
	}
	return total <= maxTrustBundleBytes
}
