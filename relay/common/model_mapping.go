package common

import (
	"errors"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/reasoning"
)

func ResolveChannelModelMapping(origin, mapping string) (upstream string, identity bool, err error) {
	if mapping == "" || mapping == "{}" {
		return origin, false, nil
	}
	var models map[string]string
	if err := common.UnmarshalJsonStr(mapping, &models); err != nil {
		return "", false, errors.New("unmarshal_model_mapping_failed")
	}
	current := origin
	visited := map[string]bool{current: true}
	for {
		mapped := models[current]
		if mapped == "" {
			if base := reasoning.BaseModelName(current); base != current {
				mapped = models[base]
			}
		}
		if mapped == "" || mapped == current {
			return current, mapped != "" && current == origin, nil
		}
		if visited[mapped] {
			return "", false, errors.New("model_mapping_contains_cycle")
		}
		visited[mapped] = true
		current = mapped
	}
}
