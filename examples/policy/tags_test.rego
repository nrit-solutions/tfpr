# Unit tests for tags.rego: copy both into policy/ and run `conftest verify --policy policy`.
package main_test

import data.main
import rego.v1

plan(resource) := {"resource_changes": [resource]}

azurerm_storage(tags) := {
	"address": "azurerm_storage_account.this",
	"type": "azurerm_storage_account",
	"change": {"actions": ["create"], "after": {"name": "stexample", "tags": tags}},
}

azapi_storage(tags) := {
	"address": "azapi_resource.storage",
	"type": "azapi_resource",
	"change": {"actions": ["create"], "after": {
		"type": "Microsoft.Storage/storageAccounts@2023-05-01",
		"name": "stexample",
		"tags": tags,
	}},
}

owner_required_denials(input_plan) := {result |
	some result in main.deny with input as input_plan
	result.policy == "tags.owner-required"
}

test_azurerm_storage_without_owner_is_denied if {
	denials := owner_required_denials(plan(azurerm_storage({"env": "prod"})))
	{d.resource | some d in denials} == {"azurerm_storage_account.this"}
}

test_azapi_storage_without_owner_is_denied if {
	denials := owner_required_denials(plan(azapi_storage({"env": "prod"})))
	{d.resource | some d in denials} == {"azapi_resource.storage"}
}

test_empty_owner_is_denied if {
	denials := owner_required_denials(plan(azurerm_storage({"owner": ""})))
	count(denials) == 1
}

test_non_empty_owner_is_not_denied if {
	count(owner_required_denials(plan(azurerm_storage({"owner": "platform-team"})))) == 0
	count(owner_required_denials(plan(azapi_storage({"owner": "platform-team"})))) == 0
}

test_destroy_is_not_denied if {
	destroy := {
		"address": "azurerm_storage_account.this",
		"type": "azurerm_storage_account",
		"change": {"actions": ["delete"], "before": {"tags": {}}, "after": null},
	}
	count(owner_required_denials(plan(destroy))) == 0
}

test_replace_without_owner_is_denied if {
	replace := json.patch(azurerm_storage({"env": "prod"}), [{"op": "replace", "path": "/change/actions", "value": ["delete", "create"]}])
	count(owner_required_denials(plan(replace))) == 1
}

test_no_op_is_not_denied if {
	unchanged := json.patch(azurerm_storage({"env": "prod"}), [{"op": "replace", "path": "/change/actions", "value": ["no-op"]}])
	count(owner_required_denials(plan(unchanged))) == 0
}
