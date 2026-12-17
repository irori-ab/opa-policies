package policies.gcp.ci_identities

# CI identities: service accounts kiban's foundation creates so pipelines in other repositories can act in a
# workspace's project (foundation/gcp/ci-identities.tf in kiban). They may deploy, never grant roles, impersonate,
# or manage keys and roles. They are found by their resources' names, ci, in the root module.

# Permissions a ci custom role must never contain
forbidden_permission_patterns := [
	`\.setIamPolicy$`,
	`^iam\.serviceAccounts\.(actAs|getAccessToken|getOpenIdToken|signBlob|signJwt|implicitDelegation)$`,
	`^iam\.serviceAccountKeys\.`,
	`^iam\.roles\.`,
]

# Predefined roles a ci identity must never get
forbidden_roles := {
	"roles/owner",
	"roles/editor",
	"roles/resourcemanager.projectIamAdmin",
	"roles/iam.securityAdmin",
	"roles/iam.serviceAccountAdmin",
	"roles/iam.serviceAccountKeyAdmin",
	"roles/iam.serviceAccountUser",
	"roles/iam.serviceAccountTokenCreator",
	"roles/iam.workloadIdentityPoolAdmin",
	"roles/iam.roleAdmin",
}

is_ci(resource, type) if {
	resource.type == type
	resource.name == "ci"
	not resource.module_address
}

# created or updated, not only deleted
applied(resource) if {
	"create" in resource.change.actions
}

applied(resource) if {
	"update" in resource.change.actions
}

deny contains violation if {
	some resource in input.resource_changes
	is_ci(resource, "google_project_iam_custom_role")
	applied(resource)

	some permission in object.get(resource.change.after, "permissions", [])
	some pattern in forbidden_permission_patterns
	regex.match(pattern, permission)

	violation := {"msg": sprintf(
		"CI custom role %s must not contain %s: a ci identity may not grant roles, impersonate, or manage keys or roles",
		[resource.address, permission],
	)}
}

# a custom role's full name is unknown until apply: then the role is unknown here, and the custom role itself is checked
deny contains violation if {
	some resource in input.resource_changes
	is_ci(resource, "google_project_iam_member")
	applied(resource)

	role := object.get(resource.change.after, "role", "")
	role in forbidden_roles

	violation := {"msg": sprintf(
		"%s must not give a ci identity %s",
		[resource.address, role],
	)}
}

# the only thing granted on a ci service account: one exact federated principal may use it
deny contains violation if {
	some resource in input.resource_changes
	is_ci(resource, "google_service_account_iam_member")
	applied(resource)

	role := object.get(resource.change.after, "role", "")
	role != "roles/iam.workloadIdentityUser"

	violation := {"msg": sprintf(
		"%s must only grant roles/iam.workloadIdentityUser on a ci service account, not %s",
		[resource.address, role],
	)}
}

deny contains violation if {
	some resource in input.resource_changes
	is_ci(resource, "google_service_account_iam_member")
	applied(resource)

	member := object.get(resource.change.after, "member", "")
	is_string(member)
	not startswith(member, "principal://")

	violation := {"msg": sprintf(
		"%s must trust one exact principal://, not %s",
		[resource.address, member],
	)}
}
