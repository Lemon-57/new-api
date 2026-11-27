package service

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/tidwall/gjson"
)

const typeSafeNoAuditableText = "no_auditable_text"
const typeSafeRulesVersion = "content-audit-13-zh-v1"
const typeSafeRulesDigest = "5ce639658346b2ca250a5daf71d77372aeff1df3cad9afa890fc1a7512aaf99e"

func typeSafeRulesVersionOf(questions gjson.Result) string {
	if !questions.IsObject() || len(questions.Raw) > 16<<10 {
		return ""
	}
	rules := questions.Map()
	if len(rules) != moderationAuditCategoryLimit {
		return ""
	}
	questionCount := 0
	questions.ForEach(func(_, _ gjson.Result) bool { questionCount++; return true })
	if questionCount != len(rules) {
		return ""
	}
	hash := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(rules)) {
		question := rules[name]
		fields := 0
		question.ForEach(func(_, _ gjson.Result) bool { fields++; return true })
		kind, instructions := question.Get("type"), question.Get("instructions")
		if !question.IsObject() || fields != 2 || kind.Str != "noul" || instructions.Type != gjson.String || strings.ContainsRune(name, 0) || strings.ContainsRune(instructions.Str, 0) {
			return ""
		}
		_, _ = io.WriteString(hash, name+"\x00noul\x00"+instructions.Str+"\x00")
	}
	if hex.EncodeToString(hash.Sum(nil)) != typeSafeRulesDigest {
		return ""
	}
	return typeSafeRulesVersion
}
