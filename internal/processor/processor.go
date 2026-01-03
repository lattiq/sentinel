package processor

import (
	"context"
	"fmt"
	"os"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/sirupsen/logrus"

	"github.com/lattiq/sentinel/internal/config"
	"github.com/lattiq/sentinel/pkg/types"
	"github.com/lattiq/sentinel/version"
)

// EventProcessor implements the CloudEvents-based event processing pipeline
type EventProcessor struct {
	config         *config.Config
	logger         *logrus.Entry
	eventFactory   *types.AuditEventFactory
	agentInstanceID string

	// Metrics
	processedEvents int64
	errorCount      int64
	lastProcessTime time.Time
}

// New creates a new event processor
func New(cfg *config.Config) (*EventProcessor, error) {
	if cfg == nil {
		return nil, fmt.Errorf("configuration is required")
	}

	logger := logrus.WithFields(logrus.Fields{
		"component": "event_processor",
		"client_id": cfg.Client.ID,
	})

	// Generate agent instance ID (hostname-based)
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = fmt.Sprintf("sentinel-%d", time.Now().Unix())
	}
	agentInstanceID := fmt.Sprintf("%s-%s", hostname, cfg.Client.ID)

	// Create audit event factory
	eventFactory := types.NewAuditEventFactory(
		cfg.Client.ID,
		agentInstanceID,
		version.Version(),
		cfg.Client.Environment,
	)

	processor := &EventProcessor{
		config:          cfg,
		logger:          logger,
		eventFactory:    eventFactory,
		agentInstanceID: agentInstanceID,
	}

	logger.WithFields(logrus.Fields{
		"agent_instance_id": agentInstanceID,
		"agent_version":     version.Version(),
	}).Info("CloudEvents processor created")

	return processor, nil
}

// ProcessEvents converts audit event data to CloudEvents
func (p *EventProcessor) ProcessEvents(ctx context.Context, auditEvents []types.AuditEventData) ([]cloudevents.Event, error) {
	if len(auditEvents) == 0 {
		return nil, nil
	}

	p.logger.WithField("event_count", len(auditEvents)).Debug("Processing audit events to CloudEvents")
	startTime := time.Now()

	var cloudEvents []cloudevents.Event
	var errors []error

	for i, auditEvent := range auditEvents {
		// Create CloudEvent using the factory
		cloudEvent, err := p.eventFactory.CreateEvent(ctx, auditEvent)
		if err != nil {
			p.errorCount++
			p.logger.WithError(err).WithFields(logrus.Fields{
				"event_index":    i,
				"collector_name": auditEvent.GetCollectorName(),
			}).Error("Failed to create CloudEvent")
			errors = append(errors, err)
			continue
		}

		// Validate the CloudEvent
		if err := p.Validate(ctx, cloudEvent); err != nil {
			p.errorCount++
			p.logger.WithError(err).WithField("event_id", cloudEvent.ID()).Error("CloudEvent validation failed")
			errors = append(errors, err)
			continue
		}

		cloudEvents = append(cloudEvents, cloudEvent)
	}

	// Update metrics
	p.processedEvents += int64(len(auditEvents))
	p.lastProcessTime = time.Now()
	processingDuration := time.Since(startTime)

	p.logger.WithFields(logrus.Fields{
		"events_processed":  len(auditEvents),
		"cloudevents_created": len(cloudEvents),
		"errors":            len(errors),
		"duration_ms":       processingDuration.Milliseconds(),
	}).Debug("CloudEvent processing completed")

	// Return error if all events failed
	if len(cloudEvents) == 0 && len(errors) > 0 {
		return nil, fmt.Errorf("failed to process any events: %d errors", len(errors))
	}

	return cloudEvents, nil
}

// Validate validates a CloudEvent against CloudEvents v1.0 spec
func (p *EventProcessor) Validate(ctx context.Context, event cloudevents.Event) error {
	// Use CloudEvents SDK built-in validation
	if err := event.Validate(); err != nil {
		return fmt.Errorf("CloudEvent validation failed: %w", err)
	}

	// Additional audit-specific validation
	extensions := event.Extensions()

	// Ensure required audit extensions are present
	if _, ok := extensions[types.ExtensionSequenceNumber]; !ok {
		return fmt.Errorf("missing required audit extension: sequencenumber")
	}
	if _, ok := extensions[types.ExtensionClientID]; !ok {
		return fmt.Errorf("missing required audit extension: clientid")
	}
	if _, ok := extensions[types.ExtensionAgentVersion]; !ok {
		return fmt.Errorf("missing required audit extension: agentversion")
	}
	if _, ok := extensions[types.ExtensionAgentInstanceID]; !ok {
		return fmt.Errorf("missing required audit extension: agentinstanceid")
	}

	return nil
}

// GetMetrics returns processing metrics
func (p *EventProcessor) GetMetrics() map[string]interface{} {
	return map[string]interface{}{
		"processed_events":  p.processedEvents,
		"error_count":       p.errorCount,
		"last_process_time": p.lastProcessTime,
	}
}
