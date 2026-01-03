package transmitter

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strconv"
	"sync"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/go-resty/resty/v2"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"

	"github.com/lattiq/sentinel/internal/config"
	"github.com/lattiq/sentinel/internal/hmac"
	"github.com/lattiq/sentinel/pkg/types"
	"github.com/lattiq/sentinel/version"
)

// HTTPTransmitter handles secure transmission of monitoring messages using resty
type HTTPTransmitter struct {
	config   *config.WatchtowerConfig
	client   *resty.Client
	logger   *logrus.Entry
	hmacAuth *hmac.Authenticator

	// Retry configuration
	retryConfig *RetryConfig

	// Metrics - integrated directly for simplicity
	mu               sync.RWMutex
	totalRequests    int64
	successfulSends  int64
	failedSends      int64
	retriedRequests  int64
	lastTransmitTime time.Time
	avgResponseTime  time.Duration
}

// RetryConfig defines retry behavior
type RetryConfig struct {
	MaxRetries      int
	InitialDelay    time.Duration
	MaxDelay        time.Duration
	BackoffFactor   float64
	RetryableErrors []int // HTTP status codes that should be retried
}

// NewHTTPTransmitter creates a new HTTP transmitter using resty
func NewHTTPTransmitter(config *config.WatchtowerConfig) (*HTTPTransmitter, error) {
	if config == nil {
		return nil, fmt.Errorf("transmission configuration is required")
	}

	logger := logrus.WithFields(logrus.Fields{
		"component": "http_transmitter",
		"endpoint":  config.Endpoint,
	})

	// Create resty client with timeout and retry configuration
	client := resty.New().
		SetTimeout(config.Timeout).
		SetRetryCount(3).
		SetRetryWaitTime(time.Second).
		SetRetryMaxWaitTime(30 * time.Second).
		AddRetryCondition(func(r *resty.Response, err error) bool {
			// Retry on network errors
			if err != nil {
				return true
			}
			// Retry on server errors and rate limiting
			statusCode := r.StatusCode()
			return statusCode >= 500 || statusCode == 429
		})

	// Default retry configuration
	retryConfig := &RetryConfig{
		MaxRetries:      3,
		InitialDelay:    time.Second,
		MaxDelay:        30 * time.Second,
		BackoffFactor:   2.0,
		RetryableErrors: []int{500, 502, 503, 504, 429}, // Server errors and rate limiting
	}

	// Create HMAC authenticator
	hmacAuth := hmac.NewHMACAuthenticator(&config.HMAC)

	transmitter := &HTTPTransmitter{
		config:      config,
		client:      client,
		logger:      logger,
		hmacAuth:    hmacAuth,
		retryConfig: retryConfig,
	}

	logger.Info("HTTP transmitter created with resty")
	return transmitter, nil
}

// SendBatch transmits a batch of CloudEvents (implements Transmitter interface)
func (t *HTTPTransmitter) SendBatch(ctx context.Context, events []cloudevents.Event) (string, error) {
	if len(events) == 0 {
		return "", nil
	}

	// Generate batch ID for tracking
	batchID := uuid.New().String()

	t.logger.WithFields(logrus.Fields{
		"batch_id":    batchID,
		"event_count": len(events),
		"client_id":   t.config.ClientID,
	}).Debug("Sending CloudEvent batch")

	startTime := time.Now()

	// Record request attempt
	t.recordRequest()

	// Serialize payload as standard CloudEvents batch format (just the events array)
	// Per CloudEvents spec: application/cloudevents-batch+json must be a JSON array
	payload, err := json.Marshal(events)
	if err != nil {
		t.recordFailure()
		return "", fmt.Errorf("failed to marshal CloudEvent batch: %w", err)
	}

	// Send request
	err = t.sendRequest(ctx, payload, batchID)

	responseTime := time.Since(startTime)

	// Record success or failure
	if err != nil {
		t.recordFailure()
		t.logger.WithError(err).WithFields(logrus.Fields{
			"batch_id": batchID,
		}).Error("Failed to send CloudEvent batch")
		return batchID, fmt.Errorf("failed to send CloudEvent batch: %w", err)
	}

	t.recordSuccess(responseTime)
	t.logger.WithFields(logrus.Fields{
		"batch_id":      batchID,
		"event_count":   len(events),
		"response_time": responseTime,
	}).Debug("Successfully sent CloudEvent batch")

	return batchID, nil
}

// sendRequest sends a single HTTP request using resty
func (t *HTTPTransmitter) sendRequest(ctx context.Context, payload []byte, batchID string) error {
	// Generate HMAC signature on the uncompressed payload
	timestamp := time.Now().Unix()

	// Use CloudEvents batch endpoint (matches Watchtower backend)
	apiPath := "/watchtower/v1/audit/events/batch"
	if t.config.Endpoint != "" {
		relativePathFromEndpoint, err := extractPath(t.config.Endpoint)
		if err != nil {
			return fmt.Errorf("failed to extract path from endpoint: %w", err)
		}
		apiPath = path.Join(relativePathFromEndpoint, apiPath)
	}

	signature, err := t.hmacAuth.GenerateSignature("POST", apiPath, payload, timestamp)
	if err != nil {
		return fmt.Errorf("failed to generate HMAC signature: %w", err)
	}

	// Debug logging for HMAC troubleshooting
	t.logger.WithFields(logrus.Fields{
		"method":       "POST",
		"path":         apiPath,
		"payload_size": len(payload),
		"timestamp":    timestamp,
		"signature":    signature[:20] + "...", // First 20 chars for debugging
	}).Debug("HMAC signature generated")

	// Compress payload after signature calculation if configured
	requestPayload := payload
	if t.config.Compression {
		compressedPayload, err := t.compressPayload(payload)
		if err != nil {
			return fmt.Errorf("failed to compress payload: %w", err)
		}
		requestPayload = compressedPayload
	}

	// Prepare request with CloudEvents standard headers
	// Only X-Client-ID is custom (required by Watchtower for routing/auth)
	// All other metadata is in the CloudEvent extensions
	request := t.client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/cloudevents-batch+json"). // Standard CloudEvents batch content type
		SetHeader("User-Agent", fmt.Sprintf("lattiq-sentinel/%s", version.Version())).
		SetHeader(t.config.HMAC.HeaderName, signature).
		SetHeader(t.config.HMAC.TimestampHeader, strconv.FormatInt(timestamp, 10)).
		SetHeader("X-Client-ID", t.config.ClientID). // Required by Watchtower
		SetBody(requestPayload)

	// Set compression header if payload was compressed
	if t.config.Compression {
		request.SetHeader("Content-Encoding", "gzip")
	}

	t.logger.WithFields(logrus.Fields{
		"batch_id":   batchID,
		"client_id":  t.config.ClientID,
		"endpoint":   t.config.Endpoint + apiPath,
		"compressed": t.config.Compression,
	}).Debug("Sending HTTP request")

	// Send request
	resp, err := request.Post(t.config.Endpoint + apiPath)
	if err != nil {
		return fmt.Errorf("HTTP request failed: %w", err)
	}

	// Check response status
	if !resp.IsSuccess() {
		return &HTTPError{
			StatusCode: resp.StatusCode(),
			Message:    string(resp.Body()),
		}
	}

	t.logger.WithField("status_code", resp.StatusCode()).Debug("CloudEvents batch sent successfully")
	return nil
}

// compressPayload compresses the payload using gzip
func (t *HTTPTransmitter) compressPayload(payload []byte) ([]byte, error) {
	var buf bytes.Buffer
	gzWriter := gzip.NewWriter(&buf)

	_, err := gzWriter.Write(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to write to gzip writer: %w", err)
	}

	err = gzWriter.Close()
	if err != nil {
		return nil, fmt.Errorf("failed to close gzip writer: %w", err)
	}

	return buf.Bytes(), nil
}

// Metrics methods
func (t *HTTPTransmitter) recordRequest() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.totalRequests++
}

func (t *HTTPTransmitter) recordSuccess(responseTime time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.successfulSends++
	t.lastTransmitTime = time.Now()

	// Update average response time (simple moving average)
	if t.avgResponseTime == 0 {
		t.avgResponseTime = responseTime
	} else {
		t.avgResponseTime = (t.avgResponseTime + responseTime) / 2
	}
}

func (t *HTTPTransmitter) recordFailure() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.failedSends++
}

func (t *HTTPTransmitter) recordRetry() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.retriedRequests++
}

// Health returns the transmitter health status (implements Transmitter interface)
func (t *HTTPTransmitter) Health() types.TransmitterHealth {
	t.mu.RLock()
	defer t.mu.RUnlock()

	// Determine status based on recent activity and error rate
	status := "healthy"
	if t.totalRequests > 0 {
		failureRate := float64(t.failedSends) / float64(t.totalRequests)
		if failureRate > 0.5 {
			status = "error"
		} else if failureRate > 0.2 {
			status = "degraded"
		}
	}

	successRate := 0.0
	if t.totalRequests > 0 {
		successRate = float64(t.successfulSends) / float64(t.totalRequests)
	}

	return types.TransmitterHealth{
		Status:           status,
		LastTransmission: t.lastTransmitTime,
		MessagesSent:     t.successfulSends,
		ErrorsCount:      t.failedSends,
		Performance: types.PerformanceStats{
			AvgLatency:  t.avgResponseTime,
			SuccessRate: successRate,
			Throughput:  0, // TODO: Calculate throughput
			LastUpdated: time.Now(),
		},
	}
}

// GetMetrics returns transmission metrics
func (t *HTTPTransmitter) GetMetrics() types.TransmissionMetrics {
	t.mu.RLock()
	defer t.mu.RUnlock()

	successRate := 0.0
	if t.totalRequests > 0 {
		successRate = float64(t.successfulSends) / float64(t.totalRequests)
	}

	return types.TransmissionMetrics{
		TotalRequests:    t.totalRequests,
		SuccessfulSends:  t.successfulSends,
		FailedSends:      t.failedSends,
		RetriedRequests:  t.retriedRequests,
		SuccessRate:      successRate,
		AvgResponseTime:  t.avgResponseTime,
		LastTransmitTime: t.lastTransmitTime,
	}
}

// HTTPError represents an HTTP error response
type HTTPError struct {
	StatusCode int
	Message    string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
}

func extractPath(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	return u.Path, nil
}
