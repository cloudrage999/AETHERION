package change

import (
	"testing"
	"time"
)

func at(t *testing.T, zone, s string) time.Time {
	t.Helper()
	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	x, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestWindowOpenings(t *testing.T) {
	sunday := Window{Name: "Sunday night", Kind: "weekly", Days: []int{0}, StartTime: "23:00", Timezone: "Europe/Berlin", Minutes: 180}
	dst := Window{Name: "early", Kind: "weekly", Days: []int{0}, StartTime: "02:30", Timezone: "Europe/Berlin", Minutes: 60}
	for _, c := range []struct {
		name     string
		w        Window
		now      time.Time
		open     bool
		from, to time.Time
	}{
		{"before", sunday, at(t, "Europe/Berlin", "2027-01-02 12:00"), false, at(t, "Europe/Berlin", "2027-01-03 23:00"), at(t, "Europe/Berlin", "2027-01-04 02:00")},
		{"after midnight it is still Sunday's window", sunday, at(t, "Europe/Berlin", "2027-01-04 01:59"), true, at(t, "Europe/Berlin", "2027-01-03 23:00"), at(t, "Europe/Berlin", "2027-01-04 02:00")},
		{"the end is not part of it", sunday, at(t, "Europe/Berlin", "2027-01-04 02:00"), false, at(t, "Europe/Berlin", "2027-01-10 23:00"), at(t, "Europe/Berlin", "2027-01-11 02:00")},
		{"the clock skips the start", dst, at(t, "UTC", "2027-03-27 12:00"), false, at(t, "UTC", "2027-03-28 01:30"), at(t, "UTC", "2027-03-28 02:30")},
	} {
		from, to, ok := c.w.opening(c.now)
		if !ok || !from.Equal(c.from) || !to.Equal(c.to) || c.open != !c.now.Before(from) {
			t.Errorf("%s: %v to %v, ok %v", c.name, from, to, ok)
		}
	}
	start := at(t, "UTC", "2027-01-02 10:00")
	once := Window{Name: "extra", Kind: "once", StartsAt: &start, Minutes: 60}
	noon := at(t, "UTC", "2027-01-02 12:00")
	if _, _, ok := once.opening(noon); ok {
		t.Error("a window for one occasion does not come again")
	}
	if at, _ := nextStart([]Window{once}, noon); at != nil {
		t.Error("without a weekly window nothing waits")
	}
	if at, _ := nextStart([]Window{once, sunday}, start.Add(time.Minute)); at != nil {
		t.Error("a window for one occasion opens the environment too")
	}
	if at, name := nextStart([]Window{once, sunday}, start.Add(-time.Hour)); at == nil || !at.Equal(start) || name != "extra" {
		t.Errorf("the next opening: %v %s", at, name)
	}
}
