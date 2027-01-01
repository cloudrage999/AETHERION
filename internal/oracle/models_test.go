package oracle

import (
	"math"
	"math/rand"
	"testing"
	"time"
)

func series(n int, step time.Duration, f func(i int) float64) []Point {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	out := make([]Point, n)
	for i := range out {
		out[i] = Point{T: t0.Add(time.Duration(i) * step), V: f(i)}
	}
	return out
}

func TestLinearExhaustion(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	// Disk grows 2 GB/day from 100 GB with noise; limit 200 GB is reached on day 50.
	pts := series(30*4, 6*time.Hour, func(i int) float64 { return 100 + 2*float64(i)/4 + r.NormFloat64()*0.5 })
	f, err := Best(pts)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(f.Slope-2) > 0.1 || f.MAPE > 2 {
		t.Fatalf("fit: %+v", f)
	}
	exp, early, late := f.Exhaustion(200, pts[len(pts)-1].T, 180*24*time.Hour)
	day50 := pts[0].T.Add(50 * 24 * time.Hour)
	if exp == nil || early == nil || late == nil || math.Abs(exp.Sub(day50).Hours()) > 48 || !early.Before(*exp) || !late.After(*exp) {
		t.Fatalf("exhaustion: %v %v %v (want about %v)", early, exp, late, day50)
	}
	// A flat series never reaches the limit.
	flat := series(100, time.Hour, func(i int) float64 { return 50 + r.NormFloat64() })
	ff, _ := Best(flat)
	if e, _, _ := ff.Exhaustion(200, flat[len(flat)-1].T, 90*24*time.Hour); e != nil {
		t.Fatalf("flat series exhausted at %v", e)
	}
	if _, err := Best(pts[:5]); err != ErrInsufficient {
		t.Fatal("short history must be refused")
	}
}

func TestPredictionRangeCoverage(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	pts := series(200, time.Hour, func(i int) float64 { return 10 + 0.5*float64(i)/24 + r.NormFloat64() })
	f, _ := Linear(pts[:150])
	inside := 0
	for _, p := range pts[150:] {
		_, lo, hi := f.Predict(p.T)
		if p.V >= lo && p.V <= hi {
			inside++
		}
	}
	if c := float64(inside) / 50; c < 0.75 {
		t.Fatalf("90%% range covered only %.0f%%", c*100)
	}
}

func TestHoltTracksTrendChange(t *testing.T) {
	// Flat for 60 points, then rising fast: Holt should beat a straight line on the holdout.
	pts := series(100, time.Hour, func(i int) float64 {
		if i < 60 {
			return 10
		}
		return 10 + 3*float64(i-60)
	})
	f, err := Best(pts)
	if err != nil {
		t.Fatal(err)
	}
	if f.Model != "holt" {
		t.Fatalf("expected holt, got %s (mape %.2f)", f.Model, f.MAPE)
	}
}

func TestCompareWindowsAndWilson(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	base := make([]float64, 100)
	for i := range base {
		base[i] = 120 + r.NormFloat64()*5
	}
	same := make([]float64, 30)
	worse := make([]float64, 30)
	for i := range same {
		same[i] = 120 + r.NormFloat64()*5
		worse[i] = 160 + r.NormFloat64()*5
	}
	if s, _ := CompareWindows(base, same); s.Significant {
		t.Fatalf("no change flagged: %+v", s)
	}
	if s, _ := CompareWindows(base, worse); !s.Significant || s.ChangePct < 30 {
		t.Fatalf("regression missed: %+v", s)
	}
	lo, hi := Wilson(2, 40)
	if lo <= 0 || hi >= 0.2 || lo >= 0.05 {
		t.Fatalf("wilson 2/40: %.3f-%.3f", lo, hi)
	}
	if lo, hi := Wilson(0, 0); lo != 0 || hi != 1 {
		t.Fatal("no data must mean no knowledge")
	}
}

// The 90% range must hold for the kinds of series it will meet, not only for white noise around a
// line: it is about right for most and may be too wide, but not clearly too narrow.
func TestForecastRangeIsHonest(t *testing.T) {
	kinds := map[string]func(r *rand.Rand) func(i int) float64{
		"trend with noise": func(r *rand.Rand) func(int) float64 {
			return func(i int) float64 { return 100 + 0.1*float64(i) + 5*r.NormFloat64() }
		},
		"autocorrelated": func(r *rand.Rand) func(int) float64 {
			x := 0.0
			return func(i int) float64 { x = 0.9*x + 3*r.NormFloat64(); return 100 + 0.05*float64(i) + x }
		},
		"random walk": func(r *rand.Rand) func(int) float64 {
			x := 500.0
			return func(int) float64 { x += 2 * r.NormFloat64(); return x }
		},
		"daily season": func(r *rand.Rand) func(int) float64 {
			return func(i int) float64 { return 100 + 20*math.Sin(2*math.Pi*float64(i)/24) + 2*r.NormFloat64() }
		},
	}
	const history, trials = 720, 200
	for name, kind := range kinds {
		for _, ahead := range []int{24, 168} {
			in := 0
			for seed := range int64(trials) {
				pts := series(history+ahead, time.Hour, kind(rand.New(rand.NewSource(seed))))
				f, err := Best(pts[:history])
				if err != nil {
					t.Fatal(err)
				}
				last := pts[len(pts)-1]
				if _, lo, hi := f.Predict(last.T); last.V >= lo && last.V <= hi {
					in++
				}
			}
			cover := 100 * float64(in) / trials
			t.Logf("%s, %d h ahead: %.0f%% inside", name, ahead, cover)
			if cover < 80 {
				t.Errorf("%s, %d h ahead: only %.0f%% of values fall in the 90%% range", name, ahead, cover)
			}
		}
	}
}
