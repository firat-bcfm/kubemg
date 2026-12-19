package db

import (
	"context"
	"fmt"
	"time"
)

// AIUsage counts one person's questions on their latest day. One row each: a
// new day starts the count again, so there is nothing to prune.
type AIUsage struct {
	UserID uint `gorm:"primaryKey;autoIncrement:false"`
	// Day is the UTC date the count is for, as 2006-01-02.
	Day       string `gorm:"size:10;not null"`
	Questions int    `gorm:"not null"`
}

// TableName pins the table.
func (AIUsage) TableName() string { return "ai_usage" }

// SpendAIQuestion counts one question against the person's day and reports
// whether it was within limit. One statement, so two replicas asked at once
// cannot both give out the last one; a replica whose clock is behind does not
// start the day again.
func (s *Store) SpendAIQuestion(ctx context.Context, userID uint, at time.Time, limit int) (bool, error) {
	if limit < 1 {
		return false, nil
	}
	res := s.gdb.WithContext(ctx).Exec(`
		INSERT INTO ai_usage AS held (user_id, day, questions) VALUES (?, ?, 1)
		ON CONFLICT (user_id) DO UPDATE
		SET questions = CASE WHEN held.day < EXCLUDED.day THEN 1 ELSE held.questions + 1 END,
		    day = GREATEST(held.day, EXCLUDED.day)
		WHERE held.day < EXCLUDED.day OR held.questions < ?`,
		userID, at.UTC().Format(time.DateOnly), limit)
	if res.Error != nil {
		return false, fmt.Errorf("count ai question: %w", res.Error)
	}
	return res.RowsAffected == 1, nil
}
