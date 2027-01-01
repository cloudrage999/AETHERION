package kubernetes

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestListFailsRatherThanCut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"items":[{"kind":"Pod"}],"metadata":{"continue":"more"}}`)
	}))
	defer srv.Close()
	c := &client{http: srv.Client()}
	c.cfg.server = srv.URL
	if items, err := c.list(t.Context(), "/api/v1/pods"); err == nil {
		t.Fatalf("%d objects accepted as the complete list", len(items))
	}
}
