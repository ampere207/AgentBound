package agentbound

default decision := {"effect": "deny", "reason": "outside_fixture_policy"}

decision := {"effect": "deny", "reason": "session_mismatch"} if {
	input.session != input.delegation.sid
} else := {"effect": "deny", "reason": "outside_delegated_scope"} if {
	not in_scope
} else := {"effect":"allow","reason":"checked_transfer"} if {
 input.managed
 input.proposal.tool == "flow_transfer"
} else := {"effect": "allow", "reason": "enterprise_read"} if {
 input.connector == "read"
 input.proposal.tool == "flow_read"
} else := {"effect": "require_approval", "reason": "enterprise_review"} if {
 input.connector == "write"
 input.proposal.tool == "flow_deliver"
} else := {"effect": "allow", "reason": "fixture_policy"} if {
	input.proposal.tool == "fixture_read"
	input.proposal.arguments.resource == "public/welcome"
} else := {"effect": "require_approval", "reason": "human_approval_required"} if {
	input.proposal.tool == "flow_deliver"
	input.proposal.arguments.resource == "sink/reviewed"
} else := {"effect":"require_approval","reason":"mcp_review"} if {
 input.connector=="mcp_write"
 input.proposal.tool=="mcp_call"
} else := {"effect": "allow", "reason": "mcp_policy"} if {
	input.proposal.tool == "mcp_call"
} else := {"effect": "allow", "reason": "flow_policy"} if {
 input.proposal.arguments.resource in flow_resources[input.proposal.tool]
}

flow_resources := {
	"flow_ingest":{"context/attachment","context/history","context/user","context/unknown","context/document","context/memory","context/message"},
 "flow_read": {"fixture/customer", "fixture/public", "fixture/external-note"},
	"flow_model": {"model/local","model/agent"},
	"flow_deliver": {"sink/internal", "sink/external", "sink/trusted"},
}

in_scope if {
	some scope in input.delegation.scopes
	scope.tool == input.proposal.tool
	scope.resource == input.proposal.arguments.resource
}
