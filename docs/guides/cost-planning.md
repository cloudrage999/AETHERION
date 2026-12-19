# Cost-aware architecture planning and provider comparison

Covers CAP-FIN-010, CAP-FIN-011 and CAP-NEX-035.

1. **Rate cards** (`PUT /cost-rate-cards`) price abstract units for one provider or offer,
   such as `vcpu.month`, `memory_gb.month`, `storage_gb.month`, `managed_pg.month` and
   `egress_gb`. Every card needs a `source` (a price list, contract or quote). AETHERION
   never fetches or invents prices.
2. **Plans** (`POST /cost-plans`) hold up to 10 architecture alternatives. Each alternative
   lists sized components in those units, and a plan can optionally belong to a project.
3. **Comparison** (`GET /cost-plans/{id}`, or `?rate_cards=a,b` for a subset) prices every
   alternative on every card, with a per-component breakdown:
   - A unit that a card does not price makes that cell **incomplete**. The cell lists the
     missing units, is not ranked, and the unit is never counted as zero.
   - Ranks and the cheapest option are computed **per currency**. Currencies are not converted.
4. **Decision** (`POST /cost-plans/{id}/decide`) records the alternative, card and rationale,
   and fixes the projected monthly cost. An incomplete card cannot be chosen.
5. **Projected versus actual.** Once decided, a plan tied to a project compares the
   projection with that project's actual cost records over the last 30 days, in the plan's
   currency. The result is one of `no_data`, `within_10pct`, `over` or `under`, with the delta
   and percentage.

Tested in `internal/api/costplanning_e2e_test.go`. The test covers:

- validation;
- the six-cell comparison with exact totals;
- an incomplete cell;
- per-currency ranking;
- the decision rules;
- the variance after a 30-day bill import.

## Counterfactual analysis

Once a plan tied to a project is decided, `GET /api/v1/orgs/{org}/cost-plans/{id}/counterfactual`
asks "how did the decision turn out, and what would the other alternatives have cost?"
(CAP-XPR-001). `window_days` (default 30, at most 365) bounds the period after the decision.

- **Actual**: observed cost records of the project, in the decision's currency, from the
  decision to the end of the window, with a 30-day monthly rate.
- **Baseline**: the same length of time just before the decision, and the difference between
  the two monthly rates.
- **Calibration**: actual monthly cost divided by the chosen alternative's projection.
- **Alternatives**: each one priced on the decision's rate card (`projected_monthly`), then
  `calibrated_monthly` (projection times calibration) and `vs_actual_monthly` (calibrated minus
  actual; positive means it would likely have cost more). The chosen alternative is marked
  `observed`; every other figure is marked `estimate`.
- **Change outcomes**: the project's changes and failure rate in equal windows before and after.
- **Confidence**: `none` without bills since the decision, `low` under 14 days or 14 records,
  otherwise `moderate`. The answer never claims more.
- **Assumptions**: listed with every answer, including that calibration is observed only for
  the chosen alternative and that before/after change outcomes are correlation, not cause.

Records in other currencies are listed under `other_currencies`, never converted.
