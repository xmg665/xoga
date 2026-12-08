package config

import (
	"testing"
	"time"
)

func TestDyLimitDurationWindows(t *testing.T) {
	c := Default()
	at := func(h, m int) time.Time { return time.Date(2026, 1, 1, h, m, 0, 0, time.Local) }
	if !c.InDyLimitWindow(at(3, 0)) {
		t.Fatal("empty duration must mean always active")
	}
	c.ApplyKV("dy_limit_duration", "19:00-24:00, 23:00-02:00, bogus, 25:00-26:00")
	if len(c.DyLimitDuration) != 2 {
		t.Fatalf("parsed %v", c.DyLimitDuration)
	}
	cases := map[[2]int]bool{{18, 59}: false, {19, 0}: true, {23, 59}: true, {0, 30}: true, {2, 0}: false, {12, 0}: false}
	for hm, want := range cases {
		if got := c.InDyLimitWindow(at(hm[0], hm[1])); got != want {
			t.Errorf("%02d:%02d got %v want %v", hm[0], hm[1], got, want)
		}
	}
}
