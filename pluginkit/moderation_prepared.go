package pluginkit

import (
	"context"
	"iter"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/MoeForge/moego/ojson"
	"github.com/tidwall/gjson"
)

type moderationPreparedInput struct {
	sections        []moderationInputSection
	standalone      iter.Seq[string]
	standalonePath  string
	selected        bool
	filterReminders bool
	text            string
	keywordText     string
	truncated       bool
	retainedMedia   bool
	semanticState   []byte
}

type moderationInputSection struct {
	field   string
	value   ojson.Result
	latest  int
	indexes []uint64
}

func moderationMember(value ojson.Result, name string) ojson.Result {
	var member ojson.Result
	if value.IsObject() {
		value.ForEach(func(key, child ojson.Result) bool {
			if key.Str == name {
				member = child
			}
			return true
		})
	}
	return member
}

func IsModerationSystemOneInput(format, path string) bool {
	return format == "task" && (path == "/v1/systemone" || path == "/typesafe/v1/systemone" || path == "/v1/tasks/typesafe")
}

func (request *TransformRequest) prepareModerationInput(ctx context.Context, transform *TransformContext, observation bool) error {
	if request.moderationPrepared != nil || (!observation && len(request.Body) <= moderationIngressViewMinBytes) {
		return nil
	}
	policy := gjson.ParseBytes(transform.Config)
	view := &moderationPreparedInput{filterReminders: transform.Format == "claude"}
	if policy.Get("auditMode").Str == "off" || transform.Path == "/v1/moderations" ||
		!ModerationModelInScope(policy.Get("auditModelFilter").Str, policy.Get("auditModelNames").Str, transform.Model) {
		request.moderationPrepared = view
		return nil
	}
	systemOne := IsModerationSystemOneInput(transform.Format, transform.Path)
	if (request.Form && transform.Format != "openai_image" && !systemOne) || !utf8.Valid(request.Body) {
		return nil
	}
	root := ojson.GetBytesNoCopy(request.Body, "@this")
	if !root.IsObject() {
		return nil
	}
	allUsers := policy.Get("scope").Str == "all_user"
	fields := ModerationDialogueFields(transform.Format)
	if systemOne {
		view.selectStandalone(systemOneModerationValues(ctx, systemOneModerationEnvelope(request)), "", true)
	} else if len(fields) > 0 {
		for _, field := range fields {
			value := moderationMember(root, field)
			if transform.Format == "openai" && !value.IsArray() {
				view.selectStandalone(moderationStringInputs(moderationMember(root, "prompt"), allUsers), "", false)
				break
			}
			section := moderationInputSection{field: field, value: value, latest: -1}
			if value.IsArray() {
				for index := range selectedModerationTurns(value, field, allUsers, view.filterReminders) {
					if err := ctx.Err(); err != nil {
						return err
					}
					if !allUsers {
						section.latest = index
						break
					}
					for len(section.indexes) <= index/64 {
						section.indexes = append(section.indexes, 0)
					}
					section.indexes[index/64] |= uint64(1) << (index % 64)
				}
				if section.latest < 0 && len(section.indexes) == 0 {
					continue
				}
			} else {
				_, eligible := moderationTurn(value, field)
				if field != "input" || (value.Type != ojson.String && !eligible) {
					continue
				}
			}
			view.selected = true
			view.sections = append(view.sections, section)
		}
	} else {
		switch transform.Format {
		case "openai_image":
			view.selectStandalone(moderationStringInputs(moderationMember(root, "prompt"), allUsers), "", true)
		case "embedding":
			view.selectStandalone(moderationStringInputs(moderationMember(root, "input"), allUsers), "", false)
		case "openai_audio":
			if transform.Path == "/v1/audio/speech" {
				for _, field := range []string{"input", "text", "prompt"} {
					if value := moderationMember(root, field); value.Type == ojson.String {
						view.selectStandalone(moderationStringInputs(value, false), "/"+field, false)
						break
					}
				}
			}
		case "deepseek_tools":
			if query := moderationMember(root, "query"); transform.Path == "/v1/tools/search" && query.Type == ojson.String {
				view.selectStandalone(moderationStringInputs(query, false), "/query", false)
			}
		default:
			return nil
		}
	}
	var err error
	view.text, view.truncated, err = moderationTextPreview(ctx, view.normalizedParts(ctx, false))
	if err != nil {
		return err
	}
	view.keywordText = view.text
	if !observation && view.filterReminders && policy.Get("auditMode").Str != "observe" && policy.Get("auditKeywordMode").Str != "api_only" && policy.Get("auditKeywords").Str != "" {
		view.keywordText, _, err = moderationTextPreview(ctx, view.normalizedParts(ctx, true))
		if err != nil {
			return err
		}
	}
	request.moderationPrepared = view
	return ctx.Err()
}

func (view *moderationPreparedInput) selectStandalone(source iter.Seq[string], path string, forceSelection bool) {
	view.standalone, view.standalonePath, view.selected = source, path, forceSelection
	if !view.selected {
		for range source {
			view.selected = true
			break
		}
	}
}

func moderationJSTrim(text string) string {
	return strings.TrimFunc(text, func(value rune) bool {
		return value == '\ufeff' || (value != '\u0085' && unicode.IsSpace(value))
	})
}

func moderationStringInputs(value ojson.Result, allUsers bool) iter.Seq[string] {
	return func(yield func(string) bool) {
		if value.Type == ojson.String {
			yield(value.Str)
			return
		}
		if !value.IsArray() {
			return
		}
		var last string
		value.ForEach(func(_, item ojson.Result) bool {
			if item.Type != ojson.String || moderationJSTrim(item.Str) == "" {
				return true
			}
			if allUsers {
				return yield(item.Str)
			}
			last = item.Str
			return true
		})
		if last != "" {
			yield(last)
		}
	}
}

func (section moderationInputSection) selects(index int) bool {
	return index >= 0 && (index == section.latest || (index/64 < len(section.indexes) && section.indexes[index/64]&(uint64(1)<<(index%64)) != 0))
}

func (view *moderationPreparedInput) selectsAttachment(path string) bool {
	if view.retainedMedia {
		return view.selected
	}
	if view.standalone != nil && view.selected && (view.standalonePath == "" || path == view.standalonePath || strings.HasPrefix(path, view.standalonePath+"/")) {
		return true
	}
	pointer, found := strings.CutPrefix(path, "/")
	if !found {
		return false
	}
	field, tail, _ := strings.Cut(pointer, "/")
	for _, section := range view.sections {
		if field != section.field {
			continue
		}
		if !section.value.IsArray() {
			return true
		}
		segment, rest, _ := strings.Cut(tail, "/")
		index, err := strconv.Atoi(segment)
		if err != nil || strconv.Itoa(index) != segment || !section.selects(index) {
			return false
		}
		if field != "contents" {
			return true
		}
		parts, found := strings.CutPrefix(rest, "parts/")
		position, kind, _ := strings.Cut(parts, "/")
		if !found || position == "" || strings.ContainsFunc(position, func(char rune) bool { return char < '0' || char > '9' }) {
			return false
		}
		switch kind {
		case "fileData", "file_data", "inlineData/data", "inline_data/data":
			return true
		}
		return false
	}
	return false
}

func (view *moderationPreparedInput) normalizedParts(ctx context.Context, includeReminders bool) iter.Seq[string] {
	return func(yield func(string) bool) {
		first := true
		appendText := func(text string) bool {
			if ctx.Err() != nil {
				return false
			}
			if view.filterReminders && !includeReminders {
				trimmed := moderationJSTrim(text)
				const end = "</system-reminder>"
				if strings.HasPrefix(trimmed, "<system-reminder>") && strings.Index(trimmed, end) == len(trimmed)-len(end) {
					return true
				}
			}
			start := true
			for part := range moderationNormalizedParts(text) {
				if ctx.Err() != nil || (start && !first && !yield(" ")) || !yield(part) {
					return false
				}
				start, first = false, false
			}
			return true
		}
		if view.standalone != nil {
			for text := range view.standalone {
				if !appendText(text) {
					return
				}
			}
		}
		for _, section := range view.sections {
			if !section.value.IsArray() {
				if !moderationContentText(section.value, appendText) {
					return
				}
				continue
			}
			keepGoing := true
			index := -1
			section.value.ForEach(func(_, turn ojson.Result) bool {
				index++
				if !section.selects(index) {
					return ctx.Err() == nil
				}
				switch section.field {
				case "messages":
					keepGoing = moderationContentText(moderationMember(turn, "content"), appendText)
				case "contents":
					moderationMember(turn, "parts").ForEach(func(_, part ojson.Result) bool {
						if text := moderationMember(part, "text"); text.Type == ojson.String {
							keepGoing = appendText(text.Str)
						}
						return keepGoing
					})
				default:
					keepGoing = moderationContentText(turn, appendText)
				}
				return keepGoing
			})
			if !keepGoing || ctx.Err() != nil {
				return
			}
		}
	}
}

func moderationContentText(value ojson.Result, yield func(string) bool) bool {
	switch {
	case value.Type == ojson.String:
		return yield(value.Str)
	case value.IsArray():
		keepGoing := true
		value.ForEach(func(_, part ojson.Result) bool {
			keepGoing = moderationContentText(part, yield)
			return keepGoing
		})
		return keepGoing
	case value.IsObject():
		var kind, text, content, document ojson.Result
		value.ForEach(func(key, field ojson.Result) bool {
			switch key.Str {
			case "type":
				kind = field
			case "text":
				text = field
			case "content":
				content = field
			case "source":
				document = field
			}
			return true
		})
		if kind.Type != ojson.String && kind.Type != ojson.Null {
			return true
		}
		switch strings.ToLower(strings.TrimSpace(kind.Str)) {
		case "", "text", "input_text", "message":
			return moderationContentText(text, yield) && moderationContentText(content, yield)
		case "document":
			if kind := moderationMember(document, "type"); kind.Type == ojson.String && strings.EqualFold(strings.TrimSpace(kind.Str), "text") {
				return moderationContentText(moderationMember(document, "data"), yield)
			}
		}
	}
	return true
}

func (request *TransformRequest) fullModerationKeywordParts(ctx context.Context, text string) iter.Seq[string] {
	if request == nil {
		return nil
	}
	if view := request.moderationPrepared; view != nil && text == view.keywordText {
		return view.normalizedParts(ctx, true)
	}
	if view := request.moderationPlainText; view != nil && text == view.preview {
		return moderationNormalizedParts(view.source)
	}
	return nil
}
