package oracle

import (
	"errors"
	"math"
	"sort"
	"time"
)

// Forecasting models (CAP-NEX-023/026/027). They are deliberately simple and explainable:
// ordinary least squares and Holt's linear trend, chosen per series by a holdout backtest.
// Every forecast carries a prediction range, the model and version that produced it, and
// its limitations, so nobody reads a point estimate as a promise.

// Point is one observation.
type Point struct {
	T time.Time `json:"t"`
	V float64   `json:"v"`
}

// Fit is a fitted model that can predict at a time.
type Fit struct {
	Model    string  `json:"model"`
	Version  string  `json:"model_version"`
	Slope    float64 `json:"slope_per_day"`
	Level    float64 `json:"level"`
	SD       float64 `json:"residual_sd"`
	N        int     `json:"n"`
	MAPE     float64 `json:"backtest_mape"` // mean absolute percentage error on the holdout, %
	origin   time.Time
	last     time.Time
	xMean    float64
	sxx      float64
	interval float64 // median sample spacing in days
	widen    float64 // how much wider than the model's own range the backtest says it must be
	tested   float64 // longest horizon of the backtest, in days
}

// ErrInsufficient means there is not enough history for an honest forecast.
var ErrInsufficient = errors.New("not enough history: need at least 10 points spanning a day or more")

func days(a, b time.Time) float64 { return b.Sub(a).Hours() / 24 }

// tCrit approximates the two-sided 90% Student t critical value.
func tCrit(df int) float64 {
	table := []float64{6.314, 2.920, 2.353, 2.132, 2.015, 1.943, 1.895, 1.860, 1.833, 1.812, 1.796, 1.782, 1.771, 1.761, 1.753, 1.746, 1.740, 1.734, 1.729, 1.725}
	switch {
	case df <= 0:
		return math.Inf(1)
	case df <= len(table):
		return table[df-1]
	case df <= 30:
		return 1.70
	case df <= 60:
		return 1.67
	}
	return 1.645
}

// Linear fits ordinary least squares on time in days.
func Linear(pts []Point) (*Fit, error) {
	if err := enough(pts); err != nil {
		return nil, err
	}
	o := pts[0].T
	n := float64(len(pts))
	var sx, sy float64
	for _, p := range pts {
		sx += days(o, p.T)
		sy += p.V
	}
	mx, my := sx/n, sy/n
	var sxx, sxy float64
	for _, p := range pts {
		dx := days(o, p.T) - mx
		sxx += dx * dx
		sxy += dx * (p.V - my)
	}
	slope := 0.0
	if sxx > 0 {
		slope = sxy / sxx
	}
	icpt := my - slope*mx
	var sse float64
	for _, p := range pts {
		r := p.V - (icpt + slope*days(o, p.T))
		sse += r * r
	}
	f := &Fit{Model: "linear", Version: "ols-2", Slope: slope, Level: icpt, N: len(pts), origin: o, last: pts[len(pts)-1].T, xMean: mx, sxx: sxx, interval: spacing(pts)}
	if len(pts) > 2 {
		f.SD = math.Sqrt(sse / (n - 2))
	}
	return f, nil
}

// Holt fits double exponential smoothing with a grid search over alpha and beta that
// minimizes one-step-ahead squared error.
func Holt(pts []Point) (*Fit, error) {
	if err := enough(pts); err != nil {
		return nil, err
	}
	step := spacing(pts)
	if step <= 0 {
		step = 1
	}
	best, bestSSE := [2]float64{}, math.Inf(1)
	var bestL, bestB float64
	var bestRes []float64
	for a := 0.1; a <= 0.91; a += 0.1 {
		for b := 0.05; b <= 0.51; b += 0.05 {
			l, t := pts[0].V, (pts[1].V-pts[0].V)/math.Max(days(pts[0].T, pts[1].T)/step, 1e-9)
			var sse float64
			res := make([]float64, 0, len(pts))
			for i := 1; i < len(pts); i++ {
				k := math.Max(days(pts[i-1].T, pts[i].T)/step, 1e-9)
				pred := l + t*k
				r := pts[i].V - pred
				res = append(res, r)
				sse += r * r
				nl := a*pts[i].V + (1-a)*pred
				t = b*(nl-l)/k + (1-b)*t
				l = nl
			}
			if sse < bestSSE {
				bestSSE, best, bestL, bestB, bestRes = sse, [2]float64{a, b}, l, t, res
			}
		}
	}
	_ = best
	f := &Fit{Model: "holt", Version: "holt-2", Slope: bestB / step, Level: bestL, N: len(pts), origin: pts[len(pts)-1].T, last: pts[len(pts)-1].T, interval: step}
	var ss float64
	for _, r := range bestRes {
		ss += r * r
	}
	if len(bestRes) > 2 {
		f.SD = math.Sqrt(ss / float64(len(bestRes)-2))
	}
	return f, nil
}

func enough(pts []Point) error {
	if len(pts) < 10 || days(pts[0].T, pts[len(pts)-1].T) < 1 {
		return ErrInsufficient
	}
	return nil
}

func spacing(pts []Point) float64 {
	if len(pts) < 2 {
		return 1
	}
	d := make([]float64, 0, len(pts)-1)
	for i := 1; i < len(pts); i++ {
		d = append(d, days(pts[i-1].T, pts[i].T))
	}
	sort.Float64s(d)
	return d[len(d)/2]
}

// Predict returns the point forecast and a 90% prediction range at t.
func (f *Fit) Predict(t time.Time) (float64, float64, float64) {
	x := days(f.origin, t)
	v := f.Level + f.Slope*x
	var w float64
	switch f.Model {
	case "linear":
		se := f.SD * math.Sqrt(1+1/float64(f.N)+sq(x-f.xMean)/math.Max(f.sxx, 1e-9))
		w = tCrit(f.N-2) * se
	default:
		// Uncertainty grows with the number of steps ahead.
		h := math.Max(days(f.last, t)/math.Max(f.interval, 1e-9), 1)
		w = tCrit(f.N-2) * f.SD * math.Sqrt(1+0.25*h)
	}
	w *= math.Max(f.widen, 1)
	if h := days(f.last, t); f.tested > 0 && h > f.tested {
		w *= math.Sqrt(h / f.tested) // further out than the history can show
	}
	return v, v - w, v + w
}

// maxPoints bounds the work of fitting; more points than this add no trend information.
const maxPoints = 500

// thin keeps every k-th point, and always the last one.
func thin(pts []Point) []Point {
	k := (len(pts) + maxPoints - 1) / maxPoints
	if k <= 1 {
		return pts
	}
	out := make([]Point, 0, maxPoints)
	for i := (len(pts) - 1) % k; i < len(pts); i += k {
		out = append(out, pts[i])
	}
	return out
}

// calibrate sets how much the range must be widened. The formulas in Predict assume that errors
// are independent, and most usage series are not like that: a value that is high now stays high for a
// while, so a model misses by more the further it looks. The model is refitted on growing parts of
// the history and its ranges are compared with what came next.
func (f *Fit) calibrate(pts []Point, fit func([]Point) (*Fit, error)) {
	const origins = 12
	var ratios []float64
	n := len(pts)
	for i := range origins {
		cut := n/3 + i*(n-n/3)/origins
		g, err := fit(pts[:cut])
		if err != nil {
			continue
		}
		f.tested = math.Max(f.tested, days(g.last, pts[n-1].T))
		for _, p := range pts[cut:] {
			if v, _, hi := g.Predict(p.T); hi > v {
				ratios = append(ratios, math.Abs(p.V-v)/(hi-v))
			}
		}
	}
	if len(ratios) == 0 {
		return
	}
	sort.Float64s(ratios)
	f.widen = math.Max(1, ratios[min(len(ratios)-1, int(float64(len(ratios))*0.95))])
}

func sq(x float64) float64 { return x * x }

// Best fits both models, backtests each on the last 20% of the history (refit on the first
// 80%), and returns the one with the lower error refitted on all points, with its range calibrated.
func Best(pts []Point) (*Fit, error) {
	if err := enough(pts); err != nil {
		return nil, err
	}
	pts = thin(pts)
	cut := len(pts) * 4 / 5
	train, test := pts[:cut], pts[cut:]
	type cand struct {
		fit  func([]Point) (*Fit, error)
		mape float64
	}
	cands := []cand{{fit: Linear}, {fit: Holt}}
	for i := range cands {
		cands[i].mape = math.Inf(1)
		if f, err := cands[i].fit(train); err == nil {
			cands[i].mape = mape(f, test)
		} else if errors.Is(err, ErrInsufficient) {
			cands[i].mape = 0 // too short to backtest: keep both equal, prefer linear
		}
	}
	pick := cands[0]
	if cands[1].mape < cands[0].mape {
		pick = cands[1]
	}
	f, err := pick.fit(pts)
	if err != nil {
		return nil, err
	}
	f.MAPE = round(pick.mape, 2)
	if math.IsInf(f.MAPE, 0) {
		f.MAPE = 0
	}
	f.calibrate(pts, pick.fit)
	return f, nil
}

func mape(f *Fit, test []Point) float64 {
	var s float64
	n := 0
	for _, p := range test {
		if p.V == 0 {
			continue
		}
		v, _, _ := f.Predict(p.T)
		s += math.Abs((p.V - v) / p.V)
		n++
	}
	if n == 0 {
		return 0
	}
	return 100 * s / float64(n)
}

func round(v float64, d int) float64 {
	p := math.Pow(10, float64(d))
	return math.Round(v*p) / p
}

// Exhaustion estimates when the series reaches limit: the expected date and the earliest
// and latest dates the prediction range allows, searching up to horizon. ok is false when
// the trend does not reach the limit within the horizon.
func (f *Fit) Exhaustion(limit float64, from time.Time, horizon time.Duration) (expected, earliest, latest *time.Time) {
	step := time.Hour
	if horizon > 60*24*time.Hour {
		step = 6 * time.Hour
	}
	for t := from; !t.After(from.Add(horizon)); t = t.Add(step) {
		v, lo, hi := f.Predict(t)
		tt := t
		if earliest == nil && hi >= limit {
			earliest = &tt
		}
		if expected == nil && v >= limit {
			expected = &tt
		}
		if latest == nil && lo >= limit {
			latest = &tt
			break
		}
	}
	return
}

// ---- regression detection (CAP-NEX-024) ----

// Shift compares a recent window with a baseline window.
type Shift struct {
	BaselineMean float64 `json:"baseline_mean"`
	RecentMean   float64 `json:"recent_mean"`
	ChangePct    float64 `json:"change_pct"`
	EffectSize   float64 `json:"effect_size"` // Cohen's d
	T            float64 `json:"t_statistic"`
	Significant  bool    `json:"significant"`
	BaselineN    int     `json:"baseline_n"`
	RecentN      int     `json:"recent_n"`
}

func meanVar(v []float64) (float64, float64) {
	var s float64
	for _, x := range v {
		s += x
	}
	m := s / float64(len(v))
	var ss float64
	for _, x := range v {
		ss += sq(x - m)
	}
	if len(v) < 2 {
		return m, 0
	}
	return m, ss / float64(len(v)-1)
}

// CompareWindows runs Welch's t-test. Significant means |t| > 3.3 (about p < 0.001 for the
// sample sizes involved), so a noisy series does not raise false alarms.
func CompareWindows(base, recent []float64) (*Shift, error) {
	if len(base) < 10 || len(recent) < 5 {
		return nil, errors.New("need at least 10 baseline and 5 recent points")
	}
	mb, vb := meanVar(base)
	mr, vr := meanVar(recent)
	s := &Shift{BaselineMean: round(mb, 4), RecentMean: round(mr, 4), BaselineN: len(base), RecentN: len(recent)}
	if mb != 0 {
		s.ChangePct = round(100*(mr-mb)/math.Abs(mb), 2)
	}
	se := math.Sqrt(vb/float64(len(base)) + vr/float64(len(recent)))
	pooled := math.Sqrt((vb + vr) / 2)
	if pooled > 0 {
		s.EffectSize = round((mr-mb)/pooled, 3)
	}
	if se > 0 {
		s.T = round((mr-mb)/se, 3)
	} else if mr != mb {
		s.T = math.Copysign(1e6, mr-mb)
	}
	s.Significant = math.Abs(s.T) > 3.3
	return s, nil
}

// ---- outcome rates (CAP-NEX-025, CAP-XPR-003) ----

// Wilson returns the 90% Wilson score interval for k failures in n trials.
func Wilson(k, n int) (float64, float64) {
	if n == 0 {
		return 0, 1
	}
	z := 1.645
	p := float64(k) / float64(n)
	nn := float64(n)
	den := 1 + z*z/nn
	c := (p + z*z/(2*nn)) / den
	h := z * math.Sqrt(p*(1-p)/nn+z*z/(4*nn*nn)) / den
	return math.Max(0, c-h), math.Min(1, c+h)
}
