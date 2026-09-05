package policyiq

# rule_id: gdpr_excerpt-001
# clause: Taking into account the state of the art, the costs of implementation and the na...
deny contains decision if {
    input.applicable_action == "governance"
    decision := {"rule_id": "gdpr_excerpt-001", "risk_level": "critical", "obligation": "implement appropriate technical and organisational measures to ensure a level of security appropriate to the risk", "source_document": "gdpr_excerpt.html"}
}
