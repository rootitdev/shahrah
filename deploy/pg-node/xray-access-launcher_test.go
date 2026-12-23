package main

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestCategoryPolicyPreservesDirectExitRules(t *testing.T) {
	raw := []byte(`{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[{"outboundTag":"block","protocol":["bittorrent"]}]}}`)
	policy := []byte(`{"enabled":true,"user_ids":[1,1,2],"domains":["domain:instagram.com"]}`)
	out, err := addCategories(raw, policy)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Routing struct {
			Rules []struct{ OutboundTag string }
		}
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	rules := cfg.Routing.Rules
	if len(rules) != 3 || rules[0].OutboundTag != "block" ||
		rules[1].OutboundTag != "CAT-instagram-u1" || rules[2].OutboundTag != "CAT-instagram-u2" {
		t.Fatalf("unexpected rules: %+v", rules)
	}
	disabled, err := addCategories(raw, []byte(`{"enabled":false,"user_ids":[1]}`))
	if err != nil || !bytes.Equal(raw, disabled) {
		t.Fatal("disabled policy changed the configuration")
	}
}
