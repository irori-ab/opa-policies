package policies.labels_or_tags

import data.policies.utils

required_labels_or_tags := {"env_owner"}

resource_changes := input.resource_changes

deny contains violation if {
	some resource in resource_changes

	utils.is_cloud_resource(resource)

	# Resources being releted are allowed to have missing labels/tags
	not "delete" in resource.change.actions

	# Skip resources that cannot have tags or labels
	utils.resource_supports_tags_or_labels(resource)

	not utils.resource_has_env_owner(resource)

	msg := sprintf("Resource '%s' (%s) is missing required labels/tags: %v", [
		resource.address,
		resource.type,
		required_labels_or_tags,
	])
	violation := {
		"msg": msg,
	}
}
