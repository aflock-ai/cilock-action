// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package attestation

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/githuboidc"
)

// The Actions token endpoint answers 503 now and then (v4.10.0's darwin/amd64
// build leg lost its artifact store to one). The action's token fetch retries
// it with the shared bounded backoff instead of failing the user's step.
func TestFetchGitHubOIDCTokenRetriesA503(t *testing.T) {
	old := githuboidc.RetryWaits
	githuboidc.RetryWaits = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { githuboidc.RetryWaits = old })

	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"value":"the-token"}`))
	}))
	defer srv.Close()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", srv.URL+"/token?api-version=2.0")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "bearer-xyz")

	got, err := fetchGitHubOIDCToken("https://platform.example/archivista")
	if err != nil || got != "the-token" {
		t.Fatalf("a 503 then a 200 must yield the token: %q, %v", got, err)
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Errorf("%d requests, want 2", n)
	}
}
