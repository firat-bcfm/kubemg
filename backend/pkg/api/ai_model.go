package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/kubemg/kubemg/backend/pkg/aimodel"
	"github.com/kubemg/kubemg/backend/pkg/db"
)

/*
 * The model behind the console's own assistant.
 *
 * Off until an administrator connects one, and nothing to do with the MCP
 * endpoint: an assistant on somebody's laptop brings its own model. One row, in
 * the shape of the mail relay's, under the rule every kept credential follows -
 * the key is write-only and goes only to the host it was given for.
 */

// aiTestTimeout bounds a test, which an administrator is waiting on. A model
// served in the network may have to be loaded first.
const aiTestTimeout = 2 * time.Minute

// aiLimit is one bound on what a question may use.
type aiLimit struct {
	name               string
	fallback, min, max int
}

var (
	aiQuestionsPerDay = aiLimit{"questions per person per day", 50, 1, 1000}
	aiMaxRounds       = aiLimit{"tool rounds per question", 12, 1, 40}
	aiMaxOutput       = aiLimit{"output tokens per question", 16000, 1000, 128000}
)

// resolve reads a requested value, the default when it was left out.
func (l aiLimit) resolve(requested *int) (int, error) {
	if requested == nil {
		return l.fallback, nil
	}
	if *requested < l.min || *requested > l.max {
		return 0, fmt.Errorf("%s must be between %d and %d", l.name, l.min, l.max)
	}
	return *requested, nil
}

// aiModelResponse is the model as the settings page reads it. The key is never
// returned, only whether one is stored.
type aiModelResponse struct {
	Configured      bool       `json:"configured"`
	Protocol        string     `json:"protocol,omitempty"`
	BaseURL         string     `json:"base_url,omitempty"`
	Model           string     `json:"model,omitempty"`
	HasKey          bool       `json:"has_key"`
	CABundle        string     `json:"ca_bundle,omitempty"`
	AllowHTTP       bool       `json:"allow_http"`
	QuestionsPerDay int        `json:"questions_per_day"`
	MaxRounds       int        `json:"max_rounds"`
	MaxOutputTokens int        `json:"max_output_tokens"`
	UpdatedAt       *time.Time `json:"updated_at,omitempty"`
}

type aiModelRequest struct {
	Protocol string `json:"protocol"`
	BaseURL  string `json:"base_url"`
	Model    string `json:"model"`
	// Key is write-only: absent keeps the stored one, "" clears it.
	Key       *string `json:"key"`
	CABundle  string  `json:"ca_bundle"`
	AllowHTTP bool    `json:"allow_http"`

	QuestionsPerDay *int `json:"questions_per_day"`
	MaxRounds       *int `json:"max_rounds"`
	MaxOutputTokens *int `json:"max_output_tokens"`
}

func toAIModelResponse(config *db.AIModelConfig) aiModelResponse {
	if config == nil {
		return aiModelResponse{
			QuestionsPerDay: aiQuestionsPerDay.fallback,
			MaxRounds:       aiMaxRounds.fallback,
			MaxOutputTokens: aiMaxOutput.fallback,
		}
	}
	updated := config.UpdatedAt
	return aiModelResponse{
		Configured:      true,
		Protocol:        config.Protocol,
		BaseURL:         config.BaseURL,
		Model:           config.Model,
		HasKey:          config.APIKey != "",
		CABundle:        config.CABundle,
		AllowHTTP:       config.AllowHTTP,
		QuestionsPerDay: config.QuestionsPerDay,
		MaxRounds:       config.MaxRounds,
		MaxOutputTokens: config.MaxOutputTokens,
		UpdatedAt:       &updated,
	}
}

func aiClientConfig(config *db.AIModelConfig) aimodel.Config {
	return aimodel.Config{
		Protocol:  config.Protocol,
		BaseURL:   config.BaseURL,
		Model:     config.Model,
		Key:       config.APIKey,
		CABundle:  config.CABundle,
		AllowHTTP: config.AllowHTTP,
	}
}

// loadAIModel reads the model, answering nil when none is connected.
func (s *server) loadAIModel(ctx context.Context) (*db.AIModelConfig, error) {
	config, err := s.store.AIModelConfig(ctx)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return config, err
}

// getAIModel returns the connected model (admin only).
func (s *server) getAIModel(c *gin.Context) {
	config, err := s.loadAIModel(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load the model connection"})
		return
	}
	c.JSON(http.StatusOK, toAIModelResponse(config))
}

// putAIModel stores the model (admin only). It is validated, never dialled:
// asking it something is its own act.
func (s *server) putAIModel(c *gin.Context) {
	caller, ok := s.currentUser(c)
	if !ok {
		return
	}
	var req aiModelRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	ctx := c.Request.Context()
	existing, err := s.loadAIModel(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load the model connection"})
		return
	}

	config := db.AIModelConfig{
		Protocol:  strings.ToLower(strings.TrimSpace(req.Protocol)),
		Model:     strings.TrimSpace(req.Model),
		CABundle:  strings.TrimSpace(req.CABundle),
		AllowHTTP: req.AllowHTTP,
		UpdatedBy: caller.ID,
	}
	if config.BaseURL, err = aimodel.NormalizeURL(config.Protocol, req.BaseURL); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	switch {
	case req.Key != nil:
		config.APIKey = strings.TrimSpace(*req.Key)
	case existing != nil && existing.APIKey != "":
		if !sameOrigin(existing.BaseURL, config.BaseURL) {
			c.JSON(http.StatusBadRequest, gin.H{"error": errRetypeCredential})
			return
		}
		config.APIKey = existing.APIKey
	}
	for _, limit := range []struct {
		aiLimit
		requested *int
		into      *int
	}{
		{aiQuestionsPerDay, req.QuestionsPerDay, &config.QuestionsPerDay},
		{aiMaxRounds, req.MaxRounds, &config.MaxRounds},
		{aiMaxOutput, req.MaxOutputTokens, &config.MaxOutputTokens},
	} {
		if *limit.into, err = limit.resolve(limit.requested); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	if len(config.BaseURL) > 512 || len(config.Model) > 255 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "the address or the model name is too long"})
		return
	}
	if err := aiClientConfig(&config).Validate(); err != nil {
		answer := gin.H{"error": err.Error()}
		if errors.Is(err, aimodel.ErrPlainHTTP) {
			// The one refusal the page can answer: it asks, and sends allow_http.
			answer["code"] = "plain_http"
		}
		c.JSON(http.StatusBadRequest, answer)
		return
	}
	if err := s.store.PutAIModelConfig(ctx, &config); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not save the model connection"})
		return
	}
	c.JSON(http.StatusOK, toAIModelResponse(&config))
}

// deleteAIModel disconnects the model (admin only). The key goes with it.
func (s *server) deleteAIModel(c *gin.Context) {
	if err := s.store.DeleteAIModelConfig(c.Request.Context()); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not remove the model connection"})
		return
	}
	c.Status(http.StatusNoContent)
}

// testAIModel asks the stored model to call a tool (admin only), and answers in
// the provider's own words when it will not.
func (s *server) testAIModel(c *gin.Context) {
	config, err := s.loadAIModel(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load the model connection"})
		return
	}
	if config == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "no model is connected - save one first"})
		return
	}
	client, err := aimodel.New(aiClientConfig(config))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(c.Request.Context(), aiTestTimeout)
	defer cancel()
	said, err := client.Check(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		err = fmt.Errorf("the model did not answer within %s", aiTestTimeout)
	}
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "model": config.Model, "said": said})
}
