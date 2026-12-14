package credentials

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

type publicationTestSource func(context.Context, string) (XSiteTrustBundle, error)

func (source publicationTestSource) FetchTrustBundle(ctx context.Context, did string) (XSiteTrustBundle, error) {
	return source(ctx, did)
}

func TestLaterPublicationCannotBeReplacedByAnOlderInFlightPull(t *testing.T) {
	const did = "did:web:site-a.example"
	carrier := []byte("synthetic carrier")
	oldStarted := make(chan struct{})
	releaseOld := make(chan struct{})
	var pulls atomic.Int32
	source := publicationTestSource(func(_ context.Context, issuer string) (XSiteTrustBundle, error) {
		bundle := XSiteTrustBundle{Issuer: issuer}
		if pulls.Add(1) == 1 {
			close(oldStarted)
			<-releaseOld
			bundle.TCs = [][]byte{carrier}
		}
		return bundle, nil
	})
	cache, err := NewPublicationCache(source, 100)
	if err != nil {
		t.Fatal(err)
	}
	old := make(chan error, 1)
	go func() {
		_, err := cache.pull(t.Context(), did, carrier, 1)
		old <- err
	}()
	<-oldStarted
	matches, err := cache.pull(t.Context(), did, carrier, 2)
	close(releaseOld)
	if err != nil || matches {
		t.Fatalf("newer publication: match=%v, error=%v", matches, err)
	}
	if err := <-old; !errors.Is(err, ErrPublicationCache) {
		t.Fatalf("superseded pull completed: %v", err)
	}
	if cache.cachedMatch(did, carrier, 2) {
		t.Fatal("superseded result restored the carrier")
	}
}
