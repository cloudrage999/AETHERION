package aws

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

// TestDiscoverReadsEveryPage serves volumes and instances over two pages each.
func TestDiscoverReadsEveryPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		next, tok := "<nextToken>p2</nextToken>", r.Form.Get("NextToken")
		if tok != "" {
			next = ""
		}
		switch a := r.Form.Get("Action"); a {
		case "GetCallerIdentity":
			fmt.Fprint(w, `<R><GetCallerIdentityResult><Account>1</Account><Arn>arn:aws:iam::1:user/a</Arn></GetCallerIdentityResult></R>`)
		case "DescribeVolumes":
			fmt.Fprintf(w, `<R><volumeSet><item><volumeId>vol-%s</volumeId></item></volumeSet>%s</R>`, tok, next)
		case "DescribeInstances":
			fmt.Fprintf(w, `<R><reservationSet><item><instancesSet><item><instanceId>i-%s</instanceId></item></instancesSet></item></reservationSet>%s</R>`, tok, next)
		default:
			fmt.Fprint(w, `<R></R>`)
		}
	}))
	defer srv.Close()
	o, err := New().Discover(t.Context(), provider.Connection{ID: "aws", Config: map[string]any{"endpoint": srv.URL, "allow_http": true, "regions": []any{"us-east-1"}},
		Secret: `{"access_key_id":"k","secret_access_key":"s"}`})
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, e := range o.Entities {
		n[e.Type]++
	}
	if n["aws.volume"] != 2 || n["aws.instance"] != 2 {
		t.Fatalf("entities %v", n)
	}
	if err := pages("X", func(string) (string, error) { return "more", nil }); err == nil {
		t.Fatal("a list cut at the limit was accepted as complete")
	}
}
