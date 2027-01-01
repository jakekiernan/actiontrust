package collect

import (
	"encoding/json"
	"sort"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

func buildGCPInventory(resources map[string]collectedResource) graph.GCPInventory {
	var inv graph.GCPInventory
	addresses := make([]string, 0, len(resources))
	for address := range resources {
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)
	for _, address := range addresses {
		res := resources[address]
		switch res.Type {
		case "google_iam_workload_identity_pool":
			inv.Pools = append(inv.Pools, graph.WIPPool{
				Address: address,
				ID:      stringField(res, "workload_identity_pool_id"),
			})
		case "google_iam_workload_identity_pool_provider":
			provider := graph.WIPProvider{
				Address:            address,
				ID:                 stringField(res, "workload_identity_pool_provider_id"),
				PoolID:             stringField(res, "workload_identity_pool_id"),
				AttributeCondition: stringField(res, "attribute_condition"),
			}
			if raw, ok := res.Values["oidc"]; ok {
				provider.Issuer = oidcIssuer(raw)
			}
			inv.Providers = append(inv.Providers, provider)
		case "google_service_account_iam_binding", "google_service_account_iam_member":
			binding := graph.SABinding{
				Address:        address,
				ServiceAccount: knownString(res, "service_account_id"),
				Role:           knownString(res, "role"),
			}
			if member := knownString(res, "member"); member != "" {
				binding.Members = []string{member}
			}
			if raw, ok := res.Values["members"]; ok {
				binding.Members = append(binding.Members, stringOrList(raw)...)
			}
			inv.Bindings = append(inv.Bindings, binding)
		}
	}
	return inv
}

func oidcIssuer(raw json.RawMessage) graph.StringField {
	var blocks []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &blocks); err != nil || len(blocks) == 0 {
		var one map[string]json.RawMessage
		if err := json.Unmarshal(raw, &one); err != nil {
			return graph.StringField{Unknown: true, Reason: "oidc block is not an object"}
		}
		blocks = []map[string]json.RawMessage{one}
	}
	if issuer, ok := blocks[0]["issuer_uri"]; ok {
		var value string
		if err := json.Unmarshal(issuer, &value); err != nil {
			return graph.StringField{Unknown: true, Reason: "issuer_uri is not a string"}
		}
		return graph.StringField{Value: value}
	}
	return graph.StringField{}
}
