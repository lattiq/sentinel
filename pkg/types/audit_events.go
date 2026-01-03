package types

// AuditEventData interface implementations for all event types

// QueryLogEvent implements AuditEventData
func (q *QueryLogEvent) GetCloudEventType() string {
	return CloudEventTypeQueryLogs
}

func (q *QueryLogEvent) GetSubject() string {
	return q.DatabaseName
}

func (q *QueryLogEvent) GetSecurityClassification() string {
	// Query logs may contain sensitive data
	return SecurityClassConfidential
}

func (q *QueryLogEvent) GetCollectorName() string {
	return "query_logs"
}

// RDSInstanceEvent implements AuditEventData
func (r *RDSInstanceEvent) GetCloudEventType() string {
	return CloudEventTypeRDSInstances
}

func (r *RDSInstanceEvent) GetSubject() string {
	return r.InstanceID
}

func (r *RDSInstanceEvent) GetSecurityClassification() string {
	// Infrastructure metadata is internal
	return SecurityClassInternal
}

func (r *RDSInstanceEvent) GetCollectorName() string {
	return "rds_instances"
}

// RDSClusterEvent implements AuditEventData
func (r *RDSClusterEvent) GetCloudEventType() string {
	return CloudEventTypeRDSClusters
}

func (r *RDSClusterEvent) GetSubject() string {
	return r.ClusterID
}

func (r *RDSClusterEvent) GetSecurityClassification() string {
	return SecurityClassInternal
}

func (r *RDSClusterEvent) GetCollectorName() string {
	return "rds_clusters"
}

// RDSConfigEvent implements AuditEventData
func (r *RDSConfigEvent) GetCloudEventType() string {
	return CloudEventTypeRDSConfig
}

func (r *RDSConfigEvent) GetSubject() string {
	return r.InstanceID
}

func (r *RDSConfigEvent) GetSecurityClassification() string {
	// Configuration changes are sensitive
	return SecurityClassConfidential
}

func (r *RDSConfigEvent) GetCollectorName() string {
	return "rds_config"
}

// RDSSnapshotEvent implements AuditEventData
func (r *RDSSnapshotEvent) GetCloudEventType() string {
	return CloudEventTypeRDSSnapshots
}

func (r *RDSSnapshotEvent) GetSubject() string {
	return r.SnapshotID
}

func (r *RDSSnapshotEvent) GetSecurityClassification() string {
	return SecurityClassInternal
}

func (r *RDSSnapshotEvent) GetCollectorName() string {
	return "rds_snapshots"
}

// CloudTrailEvent implements AuditEventData
func (c *CloudTrailEvent) GetCloudEventType() string {
	return CloudEventTypeCloudTrail
}

func (c *CloudTrailEvent) GetSubject() string {
	if c.ResourceName != "" {
		return c.ResourceName
	}
	return c.EventName
}

func (c *CloudTrailEvent) GetSecurityClassification() string {
	// API audit trail is sensitive
	return SecurityClassConfidential
}

func (c *CloudTrailEvent) GetCollectorName() string {
	return "cloudtrail"
}

// HealthEvent implements AuditEventData
func (h *HealthEvent) GetCloudEventType() string {
	return CloudEventTypeHealth
}

func (h *HealthEvent) GetSubject() string {
	return h.ComponentName
}

func (h *HealthEvent) GetSecurityClassification() string {
	return SecurityClassInternal
}

func (h *HealthEvent) GetCollectorName() string {
	return "health"
}

// AgentHealthEvent implements AuditEventData
func (a *AgentHealthEvent) GetCloudEventType() string {
	return CloudEventTypeAgentHealth
}

func (a *AgentHealthEvent) GetSubject() string {
	return a.AgentVersion
}

func (a *AgentHealthEvent) GetSecurityClassification() string {
	return SecurityClassInternal
}

func (a *AgentHealthEvent) GetCollectorName() string {
	return "agent_health"
}

// ConfigEvent implements AuditEventData
func (c *ConfigEvent) GetCloudEventType() string {
	return CloudEventTypeConfigChange
}

func (c *ConfigEvent) GetSubject() string {
	return c.ClientID
}

func (c *ConfigEvent) GetSecurityClassification() string {
	// Configuration changes are sensitive
	return SecurityClassConfidential
}

func (c *ConfigEvent) GetCollectorName() string {
	return "config_change"
}
