package db

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The last question of the day is given out once, however many replicas are
// asked for it together. See postgresStore for how to run this.
func TestPostgresAIQuestionsPerDay(t *testing.T) {
	store, gdb := postgresStore(t)
	if err := gdb.AutoMigrate(&AIUsage{}); err != nil {
		t.Fatal(err)
	}
	ctx, today := context.Background(), time.Date(2026, 12, 19, 23, 0, 0, 0, time.UTC)

	var given atomic.Int32
	var asking sync.WaitGroup
	for range 20 {
		asking.Go(func() {
			ok, err := store.SpendAIQuestion(ctx, 7, today, 5)
			if err != nil {
				t.Error(err)
			}
			if ok {
				given.Add(1)
			}
		})
	}
	asking.Wait()
	if given.Load() != 5 {
		t.Fatalf("%d questions were given out of 5", given.Load())
	}
	for _, spend := range []struct {
		name string
		user uint
		at   time.Time
		want bool
	}{
		{"the same day", 7, today, false},
		{"another person", 8, today, true},
		{"the next day", 7, today.Add(2 * time.Hour), true},
	} {
		if ok, err := store.SpendAIQuestion(ctx, spend.user, spend.at, 5); err != nil || ok != spend.want {
			t.Errorf("%s: %v, %v", spend.name, ok, err)
		}
	}
	// A replica still on yesterday adds to today rather than starting it again.
	for range 4 {
		if ok, err := store.SpendAIQuestion(ctx, 7, today, 5); err != nil || !ok {
			t.Fatalf("a clock behind: %v, %v", ok, err)
		}
	}
	if ok, _ := store.SpendAIQuestion(ctx, 7, today.Add(2*time.Hour), 5); ok {
		t.Error("a clock behind started the day again")
	}
}
