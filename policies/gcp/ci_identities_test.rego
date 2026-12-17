package policies.gcp.ci_identities

change(type, name, actions, after) := {"resource_changes": [{
	"address": sprintf("%s.%s[\"lab/site\"]", [type, name]),
	"type": type,
	"name": name,
	"change": {"actions": actions, "after": after},
}]}

custom_role(permissions) := change("google_project_iam_custom_role", "ci", ["create"], {"permissions": permissions})

grant(role) := change("google_project_iam_member", "ci", ["create"], {"role": role})

binding(role, member) := change("google_service_account_iam_member", "ci", ["create"], {"role": role, "member": member})

principal := "principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/github/subject/repo:irori-ab@72809123/site@1:ref:refs/heads/main"

test_allow_custom_role_that_deploys if {
	results := deny with input as custom_role([
		"firebase.projects.get",
		"firebasehosting.sites.get",
		"firebasehosting.sites.list",
		"firebasehosting.sites.update",
		"resourcemanager.projects.get",
	])
	count(results) == 0
}

test_deny_custom_role_that_grants_roles if {
	results := deny with input as custom_role(["firebasehosting.sites.get", "resourcemanager.projects.setIamPolicy"])
	count(results) == 1
}

test_deny_custom_role_that_impersonates if {
	results := deny with input as custom_role(["iam.serviceAccounts.actAs", "iam.serviceAccounts.getAccessToken"])
	count(results) == 2
}

test_deny_custom_role_that_manages_pools if {
	results := deny with input as custom_role(["iam.workloadIdentityPools.create", "iam.workloadIdentityPoolProviders.update"])
	count(results) == 2
}

# cloud build runs as its own service account
test_deny_custom_role_that_runs_builds if {
	results := deny with input as custom_role(["cloudbuild.builds.create"])
	count(results) == 1
}

test_deny_custom_role_that_manages_keys_or_roles if {
	results := deny with input as custom_role(["iam.serviceAccountKeys.create", "iam.roles.update"])
	count(results) == 2
}

test_allow_deleting_a_custom_role if {
	results := deny with input as change("google_project_iam_custom_role", "ci", ["delete"], null)
	count(results) == 0
}

test_allow_deploy_role if {
	results := deny with input as grant("roles/serviceusage.serviceUsageConsumer")
	count(results) == 0
}

test_deny_editor if {
	results := deny with input as grant("roles/editor")
	count(results) == 1
}

test_deny_owner if {
	results := deny with input as grant("roles/owner")
	count(results) == 1
}

test_deny_token_creator if {
	results := deny with input as grant("roles/iam.serviceAccountTokenCreator")
	count(results) == 1
}

# roles not on the allowed list are denied, also those no block list would name

# on a project it can mint tokens for every service account there, terraform-apply included
test_deny_workload_identity_user_on_the_project if {
	results := deny with input as grant("roles/iam.workloadIdentityUser")
	count(results) == 1
}

test_deny_open_id_token_creator if {
	results := deny with input as grant("roles/iam.serviceAccountOpenIdTokenCreator")
	count(results) == 1
}

test_deny_cloud_build_editor if {
	results := deny with input as grant("roles/cloudbuild.builds.editor")
	count(results) == 1
}

test_deny_firebase_hosting_admin if {
	results := deny with input as grant("roles/firebasehosting.admin")
	count(results) == 1
}

existing_role(permissions) := {
	"address": "google_project_iam_custom_role.ci[\"lab/hostingDeployer\"]",
	"type": "google_project_iam_custom_role",
	"name": "ci",
	"change": {"actions": ["no-op"], "after": {"name": "projects/lab/roles/hostingDeployer", "permissions": permissions}},
}

grant_of(role) := {
	"address": "google_project_iam_member.ci[\"lab/site/hostingDeployer\"]",
	"type": "google_project_iam_member",
	"name": "ci",
	"change": {"actions": ["create"], "after": {"role": role}},
}

# a ci custom role that already exists is in the plan as no-op, with its name and permissions
test_allow_grant_of_an_existing_ci_custom_role if {
	results := deny with input as {"resource_changes": [
		existing_role(["firebasehosting.sites.update"]),
		grant_of("projects/lab/roles/hostingDeployer"),
	]}
	count(results) == 0
}

test_deny_existing_ci_custom_role_with_forbidden_permission if {
	results := deny with input as {"resource_changes": [existing_role(["resourcemanager.projects.setIamPolicy"])]}
	count(results) == 1
}

# a role made outside kiban, or not as a ci custom role
test_deny_grant_of_a_custom_role_not_in_the_plan if {
	results := deny with input as {"resource_changes": [grant_of("projects/lab/roles/madeElsewhere")]}
	count(results) == 1
}

test_deny_grant_of_another_ci_custom_role_name if {
	results := deny with input as {"resource_changes": [
		existing_role(["firebasehosting.sites.update"]),
		grant_of("projects/lab/roles/somethingElse"),
	]}
	count(results) == 1
}

test_deny_organization_role if {
	results := deny with input as grant("organizations/1/roles/anything")
	count(results) == 1
}

test_allow_deleted_ci_custom_role_with_forbidden_permission if {
	mock_input := {"resource_changes": [{
		"address": "google_project_iam_custom_role.ci[\"lab/old\"]",
		"type": "google_project_iam_custom_role",
		"name": "ci",
		"change": {"actions": ["delete"], "after": null},
	}]}
	results := deny with input as mock_input
	count(results) == 0
}

# a custom role's name is unknown until apply, so the grant passes and the custom role itself is checked
test_allow_unknown_role if {
	results := deny with input as change("google_project_iam_member", "ci", ["create"], {})
	count(results) == 0
}

# on the first apply the pool doesn't exist yet, so the member is unknown and missing from after
test_allow_unknown_member if {
	mock_input := {"resource_changes": [{
		"address": "google_service_account_iam_member.ci[\"lab/site\"]",
		"type": "google_service_account_iam_member",
		"name": "ci",
		"change": {
			"actions": ["create"],
			"after": {"role": "roles/iam.workloadIdentityUser"},
			"after_unknown": {"member": true, "service_account_id": true},
		},
	}]}
	results := deny with input as mock_input
	count(results) == 0
}

test_allow_exact_principal if {
	results := deny with input as binding("roles/iam.workloadIdentityUser", principal)
	count(results) == 0
}

test_deny_principal_set if {
	results := deny with input as binding(
		"roles/iam.workloadIdentityUser",
		"principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/github/attribute.repository/irori-ab/site",
	)
	count(results) == 1
}

test_deny_other_role_on_the_service_account if {
	results := deny with input as binding("roles/iam.serviceAccountTokenCreator", principal)
	count(results) == 1
}

# only ci identities: foundation's own grants, such as editor for workspace apply identities, are not this policy's
test_ignore_other_grants if {
	results := deny with input as change("google_project_iam_member", "this", ["create"], {"role": "roles/editor"})
	count(results) == 0
}

test_ignore_ci_named_resources_in_modules if {
	mock_input := {"resource_changes": [{
		"address": "module.x.google_project_iam_member.ci",
		"module_address": "module.x",
		"type": "google_project_iam_member",
		"name": "ci",
		"change": {"actions": ["create"], "after": {"role": "roles/owner"}},
	}]}
	results := deny with input as mock_input
	count(results) == 0
}
