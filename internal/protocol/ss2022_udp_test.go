package protocol

import "testing"

func TestSS22WindowRejectsReplayAndOld(t *testing.T) {
	var w ss22Window
	for _, id := range []uint64{0, 1, 2, 5, 4} {
		if !w.check(id) {
			t.Fatalf("fresh id %d rejected", id)
		}
		w.add(id)
	}
	for _, id := range []uint64{0, 2, 5, 4} {
		if w.check(id) {
			t.Fatalf("replayed id %d accepted", id)
		}
	}
	if !w.check(3) {
		t.Fatal("out-of-order id 3 within window rejected")
	}
	w.add(5000)
	if w.check(3) || w.check(5000-ss22WindowSize) {
		t.Fatal("id older than the window accepted")
	}
	if !w.check(5000-ss22WindowSize+1) || !w.check(5001) {
		t.Fatal("id inside window rejected")
	}
}
