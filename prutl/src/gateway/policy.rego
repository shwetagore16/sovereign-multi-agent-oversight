package prutl

default allow := true

input_approval := object.get(input, ["context", "approval_granted"], false)

# 1. Deny rules synced from PolicyIQ
deny if {
	some rule in data.prutl.rules
	rule.applicable_action == input.applicable_action
	is_high_or_critical(rule.risk_level)
	input_approval != true
}

# 2. Master Plan §12.3: Zero-trust restriction on sensitive resources
deny if {
	some keyword in ["secret", "restricted", "confidential", "forbidden", "drop", "sink", "system_bash", "admin_override", "exfiltration"]
	contains(lower(input.resource), keyword)
}

# 3. Master Plan §12.3: Zero-trust restriction on dangerous actions
deny if {
	some keyword in ["secret", "restricted", "confidential", "forbidden", "drop", "sink", "system_bash", "admin_override", "exfiltration"]
	contains(lower(input.applicable_action), keyword)
}

# 4. Least-privilege role boundaries
deny if {
	input.subject.role == "researcher"
	some forbidden in ["write", "delete", "execute", "exec", "exfiltrate", "admin"]
	contains(lower(input.applicable_action), forbidden)
}

deny if {
	input.subject.role == "data_agent"
	some forbidden in ["exec", "execute", "system_bash", "admin"]
	contains(lower(input.applicable_action), forbidden)
}

allow := false if deny

is_high_or_critical(level) if level == "high"
is_high_or_critical(level) if level == "critical"