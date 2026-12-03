package policies.utils

test_gcp_resource if {
	mock_resource := {
		"address": "google_compute_instance.server",
		"type": "google_compute_instance",
		"change": {
			"actions": ["create"],
			"after": {},
		},
	}

	is_cloud_resource(mock_resource)
}

test_non_gcp_resource if {
	mock_resource := {
		"address": "random_resource.server",
		"type": "random_resource",
		"change": {
			"actions": ["create"],
			"after": {},
		},
	}

	not is_cloud_resource(mock_resource)
}

test_aws_resource if {
	mock_resource := {
		"address": "aws_s3_bucket.non_compliant",
		"type": "aws_s3_bucket",
		"change": {
			"actions": ["create"],
			"after": {},
		},
	}

	is_cloud_resource(mock_resource)
}

test_non_aws_resource if {
	mock_resource := {
		"address": "random_resource.server",
		"type": "random_resource",
		"change": {
			"actions": ["create"],
			"after": {},
		},
	}

	not is_cloud_resource(mock_resource)
}

test_azure_resource if {
	mock_resource := {
		"address": "azurerm_storage_account.non_compliant",
		"type": "azurerm_storage_account",
		"change": {
			"actions": ["create"],
			"after": {},
		},
	}

	is_cloud_resource(mock_resource)
}

test_non_azure_resource if {
	mock_resource := {
		"address": "random_resource.server",
		"type": "random_resource",
		"change": {
			"actions": ["create"],
			"after": {},
		},
	}

	not is_cloud_resource(mock_resource)
}

test_gcp_labels_include_env_owner if {
	mock_resource := {
		"address": "google_compute_instance.server",
		"type": "google_compute_instance",
		"change": {
			"actions": ["create"],
			"after": {"labels": {"env_owner": "alice"}},
		},
	}

	resource_supports_tags_or_labels(mock_resource)
	resource_has_env_owner(mock_resource)
}

test_monitoring_channel_user_labels_include_env_owner if {
	mock_resource := {
		"address": "google_monitoring_notification_channel.budget_alerts",
		"type": "google_monitoring_notification_channel",
		"change": {
			"actions": ["create"],
			"after": {
				"labels": {"email_address": "alerts@example.com"},
				"user_labels": {"env_owner": "alice"},
			},
		},
	}

	resource_supports_tags_or_labels(mock_resource)
	resource_has_env_owner(mock_resource)
}

test_azure_tags_include_env_owner if {
	mock_resource := {
		"address": "azurerm_storage_account.data",
		"type": "azurerm_storage_account",
		"change": {
			"actions": ["create"],
			"after": {"tags": {"env_owner": "alice"}},
		},
	}

	resource_supports_tags_or_labels(mock_resource)
	resource_has_env_owner(mock_resource)
}

test_cloud_resource_without_env_owner_is_non_compliant if {
	mock_resource := {
		"address": "google_compute_instance.server",
		"type": "google_compute_instance",
		"change": {
			"actions": ["create"],
			"after": {"labels": {"env_name": "dev"}},
		},
	}

	resource_supports_tags_or_labels(mock_resource)
	not resource_has_env_owner(mock_resource)
}

test_cloud_resource_without_tag_map_is_not_supported if {
	mock_resource := {
		"address": "google_compute_instance.server",
		"type": "google_compute_instance",
		"change": {
			"actions": ["create"],
			"after": {},
		},
	}

	not resource_supports_tags_or_labels(mock_resource)
}
