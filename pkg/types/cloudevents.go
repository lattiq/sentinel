package types

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/google/uuid"
)

// CloudEvents type constants using reverse DNS notation
const (
	CloudEventTypeQueryLogs    = "com.lattiq.sentinel.audit.query_logs"
	CloudEventTypeRDSInstances = "com.lattiq.sentinel.audit.rds_instances"
	CloudEventTypeRDSClusters  = "com.lattiq.sentinel.audit.rds_clusters"
	CloudEventTypeRDSConfig    = "com.lattiq.sentinel.audit.rds_config"
	CloudEventTypeRDSSnapshots = "com.lattiq.sentinel.audit.rds_snapshots"
	CloudEventTypeCloudTrail   = "com.lattiq.sentinel.audit.cloudtrail"
	CloudEventTypeHealth       = "com.lattiq.sentinel.audit.health"
	CloudEventTypeAgentHealth  = "com.lattiq.sentinel.audit.agent_health"
	CloudEventTypeConfigChange = "com.lattiq.sentinel.audit.config_change"
)

// CloudEvents extension attribute names
const (
	ExtensionSequenceNumber  = "sequencenumber"
	ExtensionRelatedEventID  = "relatedeventid"
	ExtensionActorType       = "actortype"
	ExtensionActorID         = "actorid"
	ExtensionAgentVersion    = "agentversion"
	ExtensionAgentInstanceID = "agentinstanceid"
	ExtensionHostname        = "hostname"
	ExtensionEnvironment     = "environment"
	ExtensionCorrelationID   = "correlationid"
	ExtensionDataHash        = "datahash"
	ExtensionClientID        = "clientid"
	ExtensionSecurityClass   = "securityclass"
	ExtensionComplianceLabel = "compliancelabel"
)

// Actor type constants
const (
	ActorTypeSystem    = "system"
	ActorTypeCollector = "collector"
	ActorTypeAgent     = "agent"
)

// Security classification constants
const (
	SecurityClassPublic       = "public"
	SecurityClassInternal     = "internal"
	SecurityClassConfidential = "confidential"
	SecurityClassRestricted   = "restricted"
)

// Global sequence number counter (atomic, monotonically increasing per agent instance)
var globalSequenceNumber int64

// AuditEventBuilder provides a fluent interface for building CloudEvents with audit metadata
type AuditEventBuilder struct {
	event            cloudevents.Event
	clientID         string
	agentInstanceID  string
	agentVersion     string
	environment      string
	hostname         string
	sequenceNumber   int64
	relatedEventID   string
	actorType        string
	actorID          string
	correlationID    string
	securityClass    string
	complianceLabels []string
	computeDataHash  bool
	source           string
}

// NewAuditEventBuilder creates a new builder for audit events
func NewAuditEventBuilder(clientID, agentInstanceID, agentVersion, environment string) *AuditEventBuilder {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = fmt.Sprintf("sentinel-%s", agentInstanceID[:8])
	}

	return &AuditEventBuilder{
		event:           cloudevents.NewEvent(),
		clientID:        clientID,
		agentInstanceID: agentInstanceID,
		agentVersion:    agentVersion,
		environment:     environment,
		hostname:        hostname,
		computeDataHash: true,
		securityClass:   SecurityClassInternal, // Default classification
	}
}

// WithEventType sets the CloudEvent type
func (b *AuditEventBuilder) WithEventType(eventType string) *AuditEventBuilder {
	b.event.SetType(eventType)
	return b
}

// WithSource sets the event source (defaults to sentinel agent instance)
func (b *AuditEventBuilder) WithSource(source string) *AuditEventBuilder {
	b.source = source
	return b
}

// WithData sets the event data payload (must be a typed event struct)
func (b *AuditEventBuilder) WithData(data interface{}) *AuditEventBuilder {
	_ = b.event.SetData(cloudevents.ApplicationJSON, data)
	return b
}

// WithSubject sets the CloudEvent subject (e.g., resource identifier)
func (b *AuditEventBuilder) WithSubject(subject string) *AuditEventBuilder {
	b.event.SetSubject(subject)
	return b
}

// WithActor sets the audit actor information (who/what generated the event)
func (b *AuditEventBuilder) WithActor(actorType, actorID string) *AuditEventBuilder {
	b.actorType = actorType
	b.actorID = actorID
	return b
}

// WithRelatedEvent links this event to a previous event (for event chains/causality)
func (b *AuditEventBuilder) WithRelatedEvent(eventID string) *AuditEventBuilder {
	b.relatedEventID = eventID
	return b
}

// WithCorrelationID sets a correlation ID for grouping related events
func (b *AuditEventBuilder) WithCorrelationID(correlationID string) *AuditEventBuilder {
	b.correlationID = correlationID
	return b
}

// WithSecurityClassification sets the security classification level
func (b *AuditEventBuilder) WithSecurityClassification(class string) *AuditEventBuilder {
	b.securityClass = class
	return b
}

// WithComplianceLabels adds compliance framework labels (e.g., SOC2, HIPAA, GDPR)
func (b *AuditEventBuilder) WithComplianceLabels(labels ...string) *AuditEventBuilder {
	b.complianceLabels = append(b.complianceLabels, labels...)
	return b
}

// WithoutDataHash disables data hash computation (for performance)
func (b *AuditEventBuilder) WithoutDataHash() *AuditEventBuilder {
	b.computeDataHash = false
	return b
}

// Build constructs the final CloudEvent with all audit extensions
func (b *AuditEventBuilder) Build() (cloudevents.Event, error) {
	// Set required CloudEvents core attributes
	b.event.SetID(uuid.New().String())
	b.event.SetSpecVersion(cloudevents.VersionV1)
	b.event.SetTime(time.Now().UTC())

	// Set source (default to agent instance URI)
	if b.source == "" {
		b.source = fmt.Sprintf("lattiq.sentinel.agent.%s", b.agentInstanceID)
	}
	b.event.SetSource(b.source)

	// Generate monotonic sequence number (atomic increment, guarantees ordering)
	seqNum := atomic.AddInt64(&globalSequenceNumber, 1)
	b.sequenceNumber = seqNum

	// Set audit extension attributes
	b.event.SetExtension(ExtensionSequenceNumber, seqNum)
	b.event.SetExtension(ExtensionClientID, b.clientID)
	b.event.SetExtension(ExtensionAgentVersion, b.agentVersion)
	b.event.SetExtension(ExtensionAgentInstanceID, b.agentInstanceID)
	b.event.SetExtension(ExtensionEnvironment, b.environment)
	b.event.SetExtension(ExtensionHostname, b.hostname)
	b.event.SetExtension(ExtensionSecurityClass, b.securityClass)

	// Set optional extensions
	if b.actorType != "" {
		b.event.SetExtension(ExtensionActorType, b.actorType)
	}
	if b.actorID != "" {
		b.event.SetExtension(ExtensionActorID, b.actorID)
	}
	if b.relatedEventID != "" {
		b.event.SetExtension(ExtensionRelatedEventID, b.relatedEventID)
	}
	if b.correlationID != "" {
		b.event.SetExtension(ExtensionCorrelationID, b.correlationID)
	}
	if len(b.complianceLabels) > 0 {
		// Store as JSON array string
		labelsJSON, _ := json.Marshal(b.complianceLabels)
		b.event.SetExtension(ExtensionComplianceLabel, string(labelsJSON))
	}

	// Compute SHA-256 hash of data field for tamper detection
	if b.computeDataHash {
		dataBytes := b.event.Data()
		if len(dataBytes) > 0 {
			hash := sha256.Sum256(dataBytes)
			b.event.SetExtension(ExtensionDataHash, hex.EncodeToString(hash[:]))
		}
	}

	// Validate the event against CloudEvents v1.0 spec
	if err := b.event.Validate(); err != nil {
		return cloudevents.Event{}, fmt.Errorf("invalid CloudEvent: %w", err)
	}

	return b.event, nil
}

// DEPRECATED: CloudEventBatch is no longer used.
// The transmitter now accepts []cloudevents.Event directly per CloudEvents v1.0 spec.
// Batch metadata is extracted from event extensions and sent as HTTP headers.
//
// CloudEventBatch previously wrapped events in a custom struct, but this violated
// the CloudEvents batch format specification which requires a pure JSON array.
//
// Kept for reference only - will be removed in future version.
/*
type CloudEventBatch struct {
	BatchID       string              `json:"batch_id"`
	ClientID      string              `json:"client_id"`
	BatchSize     int                 `json:"batch_size"`
	CreatedAt     time.Time           `json:"created_at"`
	Events        []cloudevents.Event `json:"events"`
	SequenceRange struct {
		Start int64 `json:"start"`
		End   int64 `json:"end"`
	} `json:"sequence_range"`
	AgentVersion    string                 `json:"agent_version"`
	AgentInstanceID string                 `json:"agent_instance_id"`
	Metadata        map[string]interface{} `json:"metadata,omitempty"`
}
*/

// AuditEventData is an interface that all audit event data types must implement
type AuditEventData interface {
	// GetCloudEventType returns the CloudEvent type for this event
	GetCloudEventType() string

	// GetSubject returns the subject identifier for this event (e.g., resource ID)
	GetSubject() string

	// GetSecurityClassification returns the security classification level
	GetSecurityClassification() string

	// GetCollectorName returns the name of the collector that generated this event
	GetCollectorName() string
}

// AuditEventFactory simplifies creating CloudEvents from audit event data
type AuditEventFactory struct {
	clientID        string
	agentInstanceID string
	agentVersion    string
	environment     string
}

// NewAuditEventFactory creates a new factory for building audit CloudEvents
func NewAuditEventFactory(clientID, agentInstanceID, agentVersion, environment string) *AuditEventFactory {
	return &AuditEventFactory{
		clientID:        clientID,
		agentInstanceID: agentInstanceID,
		agentVersion:    agentVersion,
		environment:     environment,
	}
}

// CreateEvent creates a CloudEvent from audit event data
func (f *AuditEventFactory) CreateEvent(ctx context.Context, eventData AuditEventData) (cloudevents.Event, error) {
	// Use interface methods to get all event metadata
	eventType := eventData.GetCloudEventType()
	subject := eventData.GetSubject()
	securityClass := eventData.GetSecurityClassification()
	collectorName := eventData.GetCollectorName()

	// Build CloudEvent
	builder := NewAuditEventBuilder(f.clientID, f.agentInstanceID, f.agentVersion, f.environment).
		WithEventType(eventType).
		WithData(eventData).
		WithActor(ActorTypeCollector, collectorName).
		WithSecurityClassification(securityClass)

	// Add optional fields
	if subject != "" {
		builder.WithSubject(subject)
	}

	return builder.Build()
}

// CreateBatch creates a batch of CloudEvents from audit event data
func (f *AuditEventFactory) CreateBatch(ctx context.Context, events []AuditEventData) ([]cloudevents.Event, error) {
	cloudEvents := make([]cloudevents.Event, 0, len(events))

	for i, eventData := range events {
		event, err := f.CreateEvent(ctx, eventData)
		if err != nil {
			return nil, fmt.Errorf("failed to create event %d: %w", i, err)
		}
		cloudEvents = append(cloudEvents, event)
	}

	// Validate each event
	for i, event := range cloudEvents {
		if err := event.Validate(); err != nil {
			return nil, fmt.Errorf("event %d validation failed: %w", i, err)
		}
	}

	return cloudEvents, nil
}
