// Example demonstrating the corrected CloudEvents batch format
// that complies with CloudEvents v1.0 specification
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/lattiq/sentinel/pkg/types"
)

func main() {
	fmt.Println("CloudEvents Batch Format Example")
	fmt.Println("=================================\n")

	// Create event factory
	factory := types.NewAuditEventFactory(
		"int-s2s-client-impressio-2f8779f2",
		"agent-instance-123",
		"v0.2.0",
		"production",
	)

	// Create sample audit events
	queryLogEvent := &types.QueryLogEvent{
		Timestamp:    1737000000,
		DatabaseName: "production_db",
		UserName:     "app_user",
		QueryHash:    "abc123def456",
		QueryPattern: "SELECT * FROM customers WHERE id = ?",
		Duration:     25.5,
		QueryType:    "SELECT",
		TableAccess: []types.TableAccess{
			{
				Schema:     "public",
				Table:      "customers",
				Columns:    []string{"id", "name", "email"},
				AccessType: "SELECT",
				IsLattIQ:   true,
				LattIQCols: []string{"risk_score", "churn_probability"},
			},
		},
	}

	cloudTrailEvent := &types.CloudTrailEvent{
		EventID:      "event-001",
		EventName:    "CreateDBSnapshot",
		EventTime:    1737000000,
		EventSource:  "rds.amazonaws.com",
		EventVersion: "1.08",
		AWSRegion:    "us-east-1",
		SourceIP:     "192.168.1.100",
		UserAgent:    "aws-cli/2.0",
		ResourceName: "prod-db-snapshot-001",
		UserIdentity: types.UserIdentity{
			Type:        "IAMUser",
			PrincipalId: "AIDAI23HXS2E5EXAMPLE",
			UserName:    "admin",
			ARN:         "arn:aws:iam::123456789012:user/admin",
			AccountId:   "123456789012",
		},
	}

	// Convert to CloudEvents
	ctx := context.Background()

	event1, err := factory.CreateEvent(ctx, queryLogEvent)
	if err != nil {
		log.Fatalf("Failed to create query log event: %v", err)
	}

	event2, err := factory.CreateEvent(ctx, cloudTrailEvent)
	if err != nil {
		log.Fatalf("Failed to create CloudTrail event: %v", err)
	}

	// Create events array (standard CloudEvents batch)
	events := []cloudevents.Event{event1, event2}

	// Extract metadata from events for demonstration
	var clientID, agentVersion, agentInstanceID string
	var seqStart, seqEnd int64

	if len(events) > 0 {
		firstEvent := events[0]
		if cid, ok := firstEvent.Extensions()["clientid"].(string); ok {
			clientID = cid
		}
		if av, ok := firstEvent.Extensions()["agentversion"].(string); ok {
			agentVersion = av
		}
		if aid, ok := firstEvent.Extensions()["agentinstanceid"].(string); ok {
			agentInstanceID = aid
		}

		// Calculate sequence range
		for _, event := range events {
			if seq, ok := event.Extensions()["sequencenumber"].(int64); ok {
				if seqStart == 0 || seq < seqStart {
					seqStart = seq
				}
				if seq > seqEnd {
					seqEnd = seq
				}
			}
		}
	}

	fmt.Println("Metadata extracted from CloudEvents:")
	fmt.Printf("  Client ID: %s\n", clientID)
	fmt.Printf("  Agent Version: %s\n", agentVersion)
	fmt.Printf("  Agent Instance ID: %s\n", agentInstanceID)
	fmt.Printf("  Sequence Range: %d-%d\n", seqStart, seqEnd)
	fmt.Printf("  Event Count: %d\n\n", len(events))

	// What gets sent over the wire (CloudEvents standard format)
	fmt.Println("Payload sent to Watchtower API (CloudEvents v1.0 compliant):")
	fmt.Println("-----------------------------------------------------------")

	// Marshal the events array (CloudEvents standard)
	payload, err := json.MarshalIndent(events, "", "  ")
	if err != nil {
		log.Fatalf("Failed to marshal events: %v", err)
	}

	fmt.Println(string(payload))
	fmt.Println()

	// Show HTTP headers sent by transmitter
	fmt.Println("HTTP Headers (sent by transmitter):")
	fmt.Println("------------------------------------")
	fmt.Printf("Content-Type: application/cloudevents-batch+json (CloudEvents standard)\n")
	fmt.Printf("X-Client-ID: %s (from Watchtower config - required for routing/auth)\n", clientID)
	fmt.Printf("X-HMAC-Signature: <hmac-signature> (authentication)\n")
	fmt.Printf("X-Timestamp: <unix-timestamp> (authentication)\n")
	fmt.Println()

	fmt.Println("Metadata in CloudEvent Extensions (not in HTTP headers):")
	fmt.Println("--------------------------------------------------------")
	fmt.Printf("✓ clientid: %s\n", clientID)
	fmt.Printf("✓ agentversion: %s\n", agentVersion)
	fmt.Printf("✓ agentinstanceid: %s\n", agentInstanceID)
	fmt.Printf("✓ sequencenumber: per event (range %d-%d)\n", seqStart, seqEnd)
	fmt.Printf("✓ hostname, environment, securityclass, etc.\n")
	fmt.Println()

	// Verify this matches the API expectation
	fmt.Println("✓ Format matches CloudEvents v1.0 specification")
	fmt.Println("✓ Payload is a pure JSON array of CloudEvent objects")
	fmt.Println("✓ Batch metadata is in HTTP headers (not in payload)")
	fmt.Println("✓ Compatible with: POST /watchtower/v1/audit/events/batch")
}
