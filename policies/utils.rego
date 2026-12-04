package policies.utils

is_cloud_resource(resource) if {
	is_resource(resource, "azurerm_")
}

is_cloud_resource(resource) if {
	is_resource(resource, "aws_")
}

is_cloud_resource(resource) if {
	is_resource(resource, "google_")
}

is_resource(resource, type) if {
	startswith(resource.type, type)
}

resource_supports_tags_or_labels(resource) if {
	is_resource(resource, "azurerm_")
	is_object(resource.change.after)
	"tags" in object.keys(resource.change.after)
}

resource_supports_tags_or_labels(resource) if {
	is_resource(resource, "aws_")
	is_object(resource.change.after)
	"tags" in object.keys(resource.change.after)
}

resource_supports_tags_or_labels(resource) if {
	is_resource(resource, "google_")
	after := resource.change.after
	is_object(after)
	some field in {"labels", "user_labels", "tags"}
	is_object(object.get(after, field, null))
}

resource_has_env_owner(resource) if {
	after := resource.change.after
	is_object(after)
	some field in {"labels", "user_labels", "tags"}
	metadata := object.get(after, field, {})
	is_object(metadata)
	owner := object.get(metadata, "env_owner", "")
	is_string(owner)
	owner != ""
}
