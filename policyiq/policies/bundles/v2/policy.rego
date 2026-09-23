package policyiq

# rule_id: eu_ai_act_article9-001
# clause: A risk management system shall be established, implemented, documented and maint...
deny contains decision if {
    input.applicable_action == "governance"
    decision := {"rule_id": "eu_ai_act_article9-001", "risk_level": "high", "obligation": "A risk management system shall be established, implemented, documented and maintained in relation to high-risk AI systems. 2.", "source_document": "eu_ai_act_article9.html"}
}
