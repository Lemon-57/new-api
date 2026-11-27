package jsplugin

import (
	"bytes"
	"context"
	"iter"
	"strings"
	"unicode/utf8"

	"github.com/MoeForge/moego/ojson"
	"github.com/QuantumNous/new-api/common"
)

const moderationIngressViewMinBytes = 512 << 10

func ModerationIngressView(body []byte, format string, allUsers bool) []byte {
	if len(body) <= moderationIngressViewMinBytes {
		return body
	}
	fields := ModerationDialogueFields(format)
	if len(fields) == 0 {
		return body
	}
	root := ojson.GetBytesNoCopy(body, "@this")
	if !root.IsObject() {
		return body
	}
	members := make(map[string]ojson.Result, len(fields))
	root.ForEach(func(key, value ojson.Result) bool {
		switch key.Str {
		case "input", "messages", "contents":
			members[key.Str] = value
		}
		return true
	})
	if format == "openai" && !members["messages"].IsArray() {
		return body
	}
	if len(fields) == 1 && len(members[fields[0]].Raw)+len(fields[0])+5 >= len(body) && !members[fields[0]].IsArray() {
		return body
	}
	var view bytes.Buffer
	view.WriteByte('{')
	for _, field := range fields {
		value := members[field]
		if !value.IsArray() && (field != "input" || (value.Type != ojson.String && !value.IsObject())) {
			continue
		}
		if value.IsObject() {
			if _, eligible := moderationTurn(value, field); !eligible {
				continue
			}
		}
		if view.Len() > 1 {
			view.WriteByte(',')
		}
		view.WriteByte('"')
		view.WriteString(field)
		view.WriteString(`":`)
		if value.IsArray() {
			if !writeModerationTurns(&view, value, field, allUsers, format == "claude", len(body)) {
				return body
			}
		} else {
			if len(value.Raw) > len(body)-view.Len()-1 {
				return body
			}
			view.WriteString(value.Raw)
		}
	}
	view.WriteByte('}')
	if view.Len() >= len(body) {
		return body
	}
	return view.Bytes()
}

func ModerationDialogueFields(format string) []string {
	switch format {
	case "openai", "claude":
		return []string{"messages"}
	case "openai_responses", "openai_responses_compaction":
		return []string{"input"}
	case "gemini":
		return []string{"contents"}
	case "openai_alpha_search":
		return []string{"input", "messages", "contents"}
	default:
		return nil
	}
}

func moderationTurn(turn ojson.Result, field string) (string, bool) {
	if !turn.IsObject() && !turn.IsArray() {
		return "", false
	}
	var role, kind, parts ojson.Result
	if turn.IsObject() {
		turn.ForEach(func(key, value ojson.Result) bool {
			switch key.Str {
			case "role":
				role = value
			case "type":
				kind = value
			case "parts":
				parts = value
			}
			return true
		})
	}
	if role.Type != ojson.Null && role.Type != ojson.String {
		return "", false
	}
	name := strings.ToLower(strings.TrimSpace(role.Str))
	if name != "user" && (field == "messages" || name != "") {
		return name, false
	}
	switch field {
	case "contents":
		return name, parts.IsArray()
	case "input":
		if kind.Type != ojson.Null && kind.Type != ojson.String {
			return name, false
		}
		switch strings.ToLower(strings.TrimSpace(kind.Str)) {
		case "", "message", "input_text", "input_image":
		default:
			return name, false
		}
	}
	return name, true
}

func writeModerationTurns(view *bytes.Buffer, value ojson.Result, field string, allUsers, skipTrailingSystem bool, limit int) bool {
	view.WriteByte('[')
	written := -1
	for index, turn := range selectedModerationTurns(value, field, allUsers, skipTrailingSystem) {
		remaining := limit - view.Len() - len(turn.Raw) - 3
		gap := index - written - 1
		if remaining < 0 || gap > remaining/5 {
			return false
		}
		if written >= 0 {
			view.WriteByte(',')
		}
		for range gap {
			view.WriteString("null,")
		}
		view.WriteString(turn.Raw)
		written = index
	}
	view.WriteByte(']')
	return true
}

func selectedModerationTurns(value ojson.Result, field string, allUsers, skipTrailingSystem bool) iter.Seq2[int, ojson.Result] {
	return func(yield func(int, ojson.Result) bool) {
		var last ojson.Result
		index, lastIndex := -1, -1
		value.ForEach(func(_, turn ojson.Result) bool {
			index++
			if allUsers || skipTrailingSystem {
				role, eligible := moderationTurn(turn, field)
				if allUsers {
					return !eligible || yield(index, turn)
				}
				if role == "system" {
					return true
				}
			}
			last, lastIndex = turn, index
			return true
		})
		if lastIndex >= 0 {
			if _, eligible := moderationTurn(last, field); eligible {
				yield(lastIndex, last)
			}
		}
	}
}

type moderationPlainTextView struct {
	source  string
	preview string
}

func (request *TransformRequest) projectModerationPlainText(ctx context.Context, format string) error {
	if request.Form || len(request.Body) <= moderationIngressViewMinBytes || (format != "openai_responses" && format != "openai_responses_compaction") {
		return nil
	}
	var input ojson.Result
	root := ojson.GetBytesNoCopy(request.Body, "@this")
	root.ForEach(func(key, value ojson.Result) bool {
		if key.Str == "input" {
			input = value
		}
		return true
	})
	if input.Type != ojson.String || len(input.Str) <= moderationIngressViewMinBytes || !utf8.ValidString(input.Str) {
		return nil
	}
	preview, truncated, err := moderationTextPreview(ctx, moderationNormalizedParts(input.Str))
	if err != nil {
		return err
	}
	encoded, err := common.Marshal(map[string]string{"input": preview})
	if err != nil {
		return err
	}
	request.Body = encoded
	if truncated {
		request.moderationPlainText = &moderationPlainTextView{source: input.Str, preview: preview}
	}
	return ctx.Err()
}

func moderationTextPreview(ctx context.Context, parts iter.Seq[string]) (string, bool, error) {
	var preview strings.Builder
	remaining := ModerationTextLimit + 1
	for part := range parts {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		for offset := range part {
			if remaining == 0 {
				part = part[:offset]
				break
			}
			remaining--
		}
		preview.WriteString(part)
		if remaining == 0 {
			if part == " " {
				remaining = 1
				continue
			}
			return preview.String(), true, nil
		}
	}
	return preview.String(), false, ctx.Err()
}

func moderationNormalizedParts(text string) iter.Seq[string] {
	return func(yield func(string) bool) {
		first := true
		for word := range strings.FieldsSeq(text) {
			if !first && !yield(" ") {
				return
			}
			first = false
			for len(word) > 8192 {
				end := 8192
				for !utf8.RuneStart(word[end]) {
					end--
				}
				if !yield(word[:end]) {
					return
				}
				word = word[end:]
			}
			if !yield(word) {
				return
			}
		}
	}
}
