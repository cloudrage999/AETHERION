package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/brokerage"
)

// ---- catalog (CAP-BRK-001..004) ----

func (s *Server) listBrkOfferings(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BrokerRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Brokerage.Offerings(r.Context(), tx, r.URL.Query().Get("category"), r.URL.Query().Get("include_retired") == "true")
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) getBrkOffering(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BrokerRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.Offering(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) putBrkOffering(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[brokerage.Offering](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BrokerWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.PutOffering(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) importBrkOfferings(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Offerings []brokerage.Offering `json:"offerings"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BrokerWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		n, err := s.Brokerage.Import(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in.Offerings)
		return map[string]any{"imported": n}, err
	})
}

func (s *Server) retireBrkOffering(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BrokerWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.RetireOffering(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

// ---- comparison (CAP-BRK-005..007) ----

func (s *Server) compareBrk(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[brokerage.Requirements](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BrokerRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.Compare(r.Context(), tx, in)
	})
}

func (s *Server) getBrkSettings(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BrokerRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.GetSettings(r.Context(), tx)
	})
}

func (s *Server) putBrkSettings(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[brokerage.Settings](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BrokerWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.PutSettings(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

// ---- acquisition (CAP-BRK-009..011) ----

func (s *Server) listBrkRequests(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BrokerRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Brokerage.Requests(r.Context(), tx, r.URL.Query().Get("status"), before)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) getBrkRequest(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BrokerRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.GetRequest(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) createBrkRequest(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[brokerage.RequestInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BrokerRequest, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.CreateRequest(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), in)
	})
}

func (s *Server) decideBrkRequest(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := decodeOptional[struct {
			Note string `json:"note"`
		}](w, r)
		if !ok {
			return
		}
		s.opsTx(w, r, authz.BrokerApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			return s.Brokerage.Decide(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), approve, in.Note)
		})
	}
}

func (s *Server) orderBrkRequest(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		PONumber        string `json:"po_number"`
		VendorReference string `json:"vendor_reference"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BrokerWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.Order(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.PONumber, in.VendorReference)
	})
}

func (s *Server) fulfilBrkRequest(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[brokerage.FulfilInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BrokerWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.Fulfil(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
	})
}

func (s *Server) cancelBrkRequest(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeOptional[struct {
		Reason string `json:"reason"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BrokerRequest, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.Cancel(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason)
	})
}

// decodeOptional accepts an empty body as the zero value (notes and reasons are optional).
func decodeOptional[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var in T
	if r.ContentLength == 0 {
		return in, true
	}
	return decodeInto[T](w, r)
}

// ---- provider marketplace feeds (CAP-BRK-012) ----

func (s *Server) listBrkFeeds(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BrokerRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Brokerage.Feeds(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) subscribeBrkFeed(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[brokerage.FeedInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.BrokerWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.Subscribe(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) getBrkFeed(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BrokerRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.Feed(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) refreshBrkFeed(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BrokerWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Brokerage.RefreshFeed(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) deleteBrkFeed(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.BrokerWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"deleted": true}, s.Brokerage.Unsubscribe(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}
