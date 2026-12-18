package agentbound

default decision := {"effect": "deny", "reason": "outside_fixture_policy"}

decision := {"effect": "deny", "reason": "session_mismatch"} if {
	input.session != input.delegation.sid
} else := {"effect": "deny", "reason": "outside_delegated_scope"} if {
	not in_scope
} else := {"effect": "allow", "reason": "fixture_policy"} if {
	input.proposal.tool == "fixture_read"
	input.proposal.arguments.resource == "public/welcome"
}

in_scope if {
	some scope in input.delegation.scopes
	scope.tool == input.proposal.tool
	scope.resource == input.proposal.arguments.resource
}
