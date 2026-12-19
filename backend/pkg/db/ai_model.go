package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// aiModelConfigID is the one row this table holds: the console's assistant
// speaks to one model. A table rather than settings keys for the reason
// smtp_configs is one - the key must be sealed.
const aiModelConfigID = 1

// AIModelConfig is the language model an administrator connected, and how much
// of it one person may use.
type AIModelConfig struct {
	ID       uint   `gorm:"primaryKey"`
	Protocol string `gorm:"size:16;not null"`
	BaseURL  string `gorm:"column:base_url;size:512;not null"`
	Model    string `gorm:"size:255;not null"`
	// APIKey is write-only: it is read back as has_key.
	APIKey   string `gorm:"column:api_key;type:text;serializer:secret" json:"-"`
	CABundle string `gorm:"column:ca_bundle;type:text"`
	// AllowHTTP records that an administrator confirmed an unencrypted address.
	AllowHTTP bool `gorm:"column:allow_http;not null;default:false"`

	QuestionsPerDay int `gorm:"not null"`
	MaxRounds       int `gorm:"not null"`
	MaxOutputTokens int `gorm:"not null"`

	UpdatedAt time.Time
	UpdatedBy uint
}

// TableName pins the table.
func (AIModelConfig) TableName() string { return "ai_model_configs" }

// AIModelConfig returns the model, or ErrNotFound when none is connected.
func (s *Store) AIModelConfig(ctx context.Context) (*AIModelConfig, error) {
	var row AIModelConfig
	err := s.gdb.WithContext(ctx).First(&row, aiModelConfigID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("load ai model config: %w", err)
	}
	return &row, nil
}

// PutAIModelConfig stores the model, replacing whatever was there.
func (s *Store) PutAIModelConfig(ctx context.Context, config *AIModelConfig) error {
	config.ID = aiModelConfigID
	config.UpdatedAt = time.Now().UTC()
	err := s.gdb.WithContext(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "id"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"protocol", "base_url", "model", "api_key", "ca_bundle", "allow_http",
			"questions_per_day", "max_rounds", "max_output_tokens", "updated_at", "updated_by",
		}),
	}).Create(config).Error
	if err != nil {
		return fmt.Errorf("put ai model config: %w", err)
	}
	return nil
}

// DeleteAIModelConfig disconnects the model.
func (s *Store) DeleteAIModelConfig(ctx context.Context) error {
	if err := s.gdb.WithContext(ctx).Delete(&AIModelConfig{}, aiModelConfigID).Error; err != nil {
		return fmt.Errorf("delete ai model config: %w", err)
	}
	return nil
}
