package prutl

default allow := true

input_approval := object.get(input, ["context", "approval_granted"], false)

deny if {
	some rule in data.prutl.rules
	rule.applicable_action == input.applicable_action
	is_high_or_critical(rule.risk_level)
	input_approval != true
}

allow := false if deny

is_high_or_critical(level) if level == "high"
is_high_or_critical(level) if level == "critical"