package policies.gcp.ci_identities

# CI identities: service accounts kiban's foundation creates so pipelines in other repositories can act in a
# workspace's project (foundation/gcp/ci-identities.tf in kiban). They may deploy, never grant roles, impersonate,
# or manage keys and roles.
#
# They are found by their resources' name, ci, in the root module. That name is part of the contract with kiban:
# renamed there, these rules stop applying without an error.
#
# A value Terraform only knows after apply is missing from change.after, so every rule reads it directly
# and doesn't apply when it's missing. The custom role behind an unknown role is checked by its permissions.

# The only predefined roles a ci identity may get. Every other roles/* is denied: the same project holds the
# workspace's terraform-apply (Editor), so a role that can mint tokens for, or run as, a service account would
# make a ci identity Editor.
allowed_predefined_roles := {
	"roles/serviceusage.serviceUsageConsumer",
}

# Permissions a ci custom role must never contain
forbidden_permission_patterns := [
	`\.setIamPolicy$`,
	`^iam\.serviceAccounts\.(actAs|getAccessToken|getOpenIdToken|signBlob|signJwt|implicitDelegation)$`,
	`^iam\.serviceAccountKeys\.`,
	`^iam\.roles\.`,
	`^iam\.workloadIdentityPool`,
	`^cloudbuild\.builds\.create$`,
]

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

# only deleted: a custom role still in use, no-op included, keeps its permissions checked
deleted(resource) if {
	resource.change.actions == ["delete"]
}

# a project custom role: allowed only if it's one of the ci custom roles, whose permissions are checked.
# organizations/*/roles/* isn't one, so it falls under the allowed predefined roles and is denied
custom_role_name(role) if {
	startswith(role, "projects/")
}

# the full names of the ci custom roles in the plan. a new role has no name until apply, but neither does a grant of it
ci_custom_role_names contains name if {
	some resource in input.resource_changes
	is_ci(resource, "google_project_iam_custom_role")
	not deleted(resource)
	name := resource.change.after.name
}

deny contains violation if {
	some resource in input.resource_changes
	is_ci(resource, "google_project_iam_custom_role")
	not deleted(resource)

	some permission in resource.change.after.permissions
	some pattern in forbidden_permission_patterns
	regex.match(pattern, permission)

	violation := {"msg": sprintf(
		"CI custom role %s must not contain %s: a ci identity may not grant roles, impersonate, or manage keys or roles",
		[resource.address, permission],
	)}
}

deny contains violation if {
	some resource in input.resource_changes
	is_ci(resource, "google_project_iam_member")
	applied(resource)

	role := resource.change.after.role
	not custom_role_name(role)
	not role in allowed_predefined_roles

	violation := {"msg": sprintf(
		"%s must not give a ci identity %s. Allowed predefined roles: %v",
		[resource.address, role, allowed_predefined_roles],
	)}
}

# a custom role made elsewhere, or not a ci custom role, would go unchecked
deny contains violation if {
	some resource in input.resource_changes
	is_ci(resource, "google_project_iam_member")
	applied(resource)

	role := resource.change.after.role
	custom_role_name(role)
	not role in ci_custom_role_names

	violation := {"msg": sprintf(
		"%s must not give a ci identity %s: only custom roles created as google_project_iam_custom_role.ci, whose permissions are checked",
		[resource.address, role],
	)}
}

# the only thing granted on a ci service account: one exact federated principal may use it
deny contains violation if {
	some resource in input.resource_changes
	is_ci(resource, "google_service_account_iam_member")
	applied(resource)

	role := resource.change.after.role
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

	member := resource.change.after.member
	not startswith(member, "principal://")

	violation := {"msg": sprintf(
		"%s must trust one exact principal://, not %s",
		[resource.address, member],
	)}
}
