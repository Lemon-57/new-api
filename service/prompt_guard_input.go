package service

import (
	"context"
	"crypto/sha256"
	"iter"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/MoeForge/moego/ojson"
)

type promptGuardTranscript struct {
	mediaSeen  map[[sha256.Size]byte]struct{}
	visit      func(text, role string) bool
	fieldBytes int
	foundText  bool
	complete   bool
}

type promptGuardMember struct {
	name  string
	value *ojson.Result
}

func readPromptGuardMembers(object ojson.Result, fields ...promptGuardMember) {
	if !object.IsObject() {
		return
	}
	object.ForEach(func(key, value ojson.Result) bool {
		for _, field := range fields {
			if field.name == key.Str {
				*field.value = value
				break
			}
		}
		return true
	})
}

func promptGuardMemberValue(object ojson.Result, name string) ojson.Result {
	var value ojson.Result
	readPromptGuardMembers(object, promptGuardMember{name, &value})
	return value
}

func (transcript *promptGuardTranscript) add(value, role string) bool {
	value = strings.TrimSpace(value)
	if !transcript.complete || value == "" {
		return transcript.complete
	}
	transcript.foundText = true
	transcript.complete = transcript.visit(value, role)
	return transcript.complete
}

func (transcript *promptGuardTranscript) content(value ojson.Result, role string) {
	switch {
	case value.Type == ojson.String:
		transcript.add(value.Str, role)
	case value.IsArray():
		value.ForEach(func(_, part ojson.Result) bool {
			var kind, text ojson.Result
			readPromptGuardMembers(part, promptGuardMember{"type", &kind}, promptGuardMember{"text", &text})
			switch strings.ToLower(strings.TrimSpace(kind.Str)) {
			case "", "text", "input_text", "output_text":
				return transcript.add(text.Str, role)
			default:
				return transcript.complete
			}
		})
	case value.IsObject():
		var parts, text ojson.Result
		readPromptGuardMembers(value, promptGuardMember{"parts", &parts}, promptGuardMember{"text", &text})
		if parts.IsArray() {
			transcript.content(parts, role)
		} else {
			transcript.add(text.Str, role)
		}
	}
}

func (transcript *promptGuardTranscript) messages(value ojson.Result, defaultRole string) {
	appendMessage := func(message ojson.Result) bool {
		var roleMember, content ojson.Result
		readPromptGuardMembers(message, promptGuardMember{"role", &roleMember}, promptGuardMember{"content", &content})
		role := strings.ToLower(strings.TrimSpace(roleMember.Str))
		if role == "" {
			role = defaultRole
		}
		switch role {
		case "user", "system", "developer", "assistant", "tool", "model":
			if content.Exists() {
				transcript.content(content, role)
			} else if message.Type == ojson.String {
				transcript.add(message.Str, role)
			} else {
				transcript.content(message, role)
			}
		}
		return transcript.complete
	}
	if value.IsArray() {
		value.ForEach(func(_, member ojson.Result) bool { return appendMessage(member) })
	} else {
		appendMessage(value)
	}
}

func (transcript *promptGuardTranscript) geminiParts(parts ojson.Result, role string) {
	if parts.IsArray() {
		parts.ForEach(func(_, part ojson.Result) bool {
			return transcript.add(promptGuardMemberValue(part, "text").Str, role)
		})
	}
}

func (transcript *promptGuardTranscript) geminiContents(value ojson.Result, systemInstruction bool) {
	appendContent := func(_, content ojson.Result) bool {
		if !content.IsObject() {
			return transcript.complete
		}
		var roleMember, parts ojson.Result
		readPromptGuardMembers(content, promptGuardMember{"role", &roleMember}, promptGuardMember{"parts", &parts})
		role := strings.ToLower(strings.TrimSpace(roleMember.Str))
		switch role {
		case "", "user", "system", "developer", "assistant", "tool", "model":
			if systemInstruction {
				role = "system"
			} else if role == "" {
				role = "user"
			}
			transcript.geminiParts(parts, role)
		}
		return transcript.complete
	}
	if value.IsArray() {
		value.ForEach(appendContent)
	} else if value.IsObject() {
		appendContent(ojson.Result{}, value)
	}
}

func (transcript *promptGuardTranscript) gemini(root ojson.Result) {
	addRequest := func(request ojson.Result) {
		var systemInstruction, alternateSystemInstruction, contents, content, instances ojson.Result
		readPromptGuardMembers(request, promptGuardMember{"systemInstruction", &systemInstruction}, promptGuardMember{"system_instruction", &alternateSystemInstruction},
			promptGuardMember{"contents", &contents}, promptGuardMember{"content", &content}, promptGuardMember{"instances", &instances})
		for _, instruction := range [...]ojson.Result{systemInstruction, alternateSystemInstruction} {
			if instruction.IsArray() {
				transcript.geminiContents(instruction, true)
			} else if parts := promptGuardMemberValue(instruction, "parts"); parts.IsArray() {
				transcript.geminiParts(parts, "system")
			} else {
				transcript.content(instruction, "system")
			}
		}
		transcript.geminiContents(contents, false)
		transcript.geminiContents(content, false)
		if instances.IsArray() {
			instances.ForEach(func(_, instance ojson.Result) bool {
				return transcript.add(promptGuardMemberValue(instance, "prompt").Str, "user")
			})
		}
	}
	addRequest(root)
	if requests := promptGuardMemberValue(root, "requests"); requests.IsArray() {
		requests.ForEach(func(_, request ojson.Result) bool {
			addRequest(request)
			return transcript.complete
		})
	}
}

var guardMediaName = strings.NewReplacer("_", "", "-", "")

func isPromptGuardMediaPayload(text string, systemOne bool) bool {
	if len(text) >= len("data:") && strings.EqualFold(text[:len("data:")], "data:") {
		if systemOne {
			return true
		}
		for _, prefix := range [...]string{"data:image/", "data:video/"} {
			if len(text) >= len(prefix) && strings.EqualFold(text[:len(prefix)], prefix) {
				return true
			}
		}
		if header, _, found := strings.Cut(text, ","); found && len(header) >= len(";base64") && strings.EqualFold(header[len(header)-len(";base64"):], ";base64") {
			return true
		}
	}
	if !systemOne {
		for _, prefix := range [...]string{"http://", "https://"} {
			if len(text) >= len(prefix) && strings.EqualFold(text[:len(prefix)], prefix) {
				return true
			}
		}
	}
	return len(text) >= 256 && strings.IndexFunc(text, func(character rune) bool {
		return !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("+/=", character))
	}) == -1
}

func (transcript *promptGuardTranscript) walk(value ojson.Result, field string, depth int, systemOne bool) bool {
	if !transcript.complete || depth > 32 {
		transcript.complete = false
		return false
	}
	switch {
	case value.Type == ojson.String:
		if !systemOne {
			switch guardMediaName.Replace(strings.ToLower(strings.TrimSpace(field))) {
			case "prompt", "inputprompt", "textprompt", "description", "query", "lyrics", "negativeprompt", "positiveprompt", "gptdescriptionprompt", "prompten", "finalprompt", "finalzhprompt", "origprompt", "actualprompt", "imageprompt", "input":
			default:
				return true
			}
		}
		text := strings.TrimSpace(value.Str)
		if systemOne && field != "assets" {
			return transcript.add(text, "user")
		}
		if isPromptGuardMediaPayload(text, systemOne) {
			return true
		}
		if systemOne || text == "" {
			return transcript.add(text, "user")
		}
		digest := sha256.Sum256([]byte(text))
		if _, seen := transcript.mediaSeen[digest]; seen {
			return true
		}
		if len(transcript.mediaSeen) >= ModerationObservationMaxBytes/16 {
			transcript.complete = false
			return false
		}
		if !transcript.add(text, "user") {
			return false
		}
		if transcript.mediaSeen == nil {
			transcript.mediaSeen = make(map[[sha256.Size]byte]struct{})
		}
		transcript.mediaSeen[digest] = struct{}{}
	case value.IsObject():
		transcript.sortedFields(value, func(key string, child ojson.Result) bool {
			if systemOne && !transcript.add(key, "user") {
				return false
			}
			if field == "assets" {
				key = field
			}
			return transcript.walk(child, key, depth+1, systemOne)
		})
	case value.IsArray():
		value.ForEach(func(_, child ojson.Result) bool {
			return transcript.walk(child, field, depth+1, systemOne)
		})
	}
	return transcript.complete
}

func (transcript *promptGuardTranscript) sortedFields(value ojson.Result, visit func(string, ojson.Result) bool) {
	if !transcript.complete || !value.IsObject() {
		return
	}
	fields := make(map[string]ojson.Result)
	value.ForEach(func(key, child ojson.Result) bool {
		transcript.fieldBytes += len(key.Str) + 16
		if transcript.fieldBytes > ModerationObservationMaxBytes {
			transcript.complete = false
			return false
		}
		fields[key.Str] = child
		return true
	})
	if !transcript.complete {
		return
	}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		if !visit(key, fields[key]) {
			return
		}
	}
}

func (transcript *promptGuardTranscript) systemOne(root ojson.Result) {
	var questions, state ojson.Result
	readPromptGuardMembers(root, promptGuardMember{"questions", &questions}, promptGuardMember{"state", &state})
	if !questions.IsObject() {
		transcript.walk(questions, "", 0, true)
	}
	transcript.sortedFields(questions, func(id string, question ojson.Result) bool {
		if !transcript.add(id, "user") {
			return false
		}
		if !question.IsObject() {
			return transcript.walk(question, "", 0, true)
		}
		transcript.sortedFields(question, func(name string, value ojson.Result) bool {
			switch name {
			case "type":
				return true
			case "instructions", "criteria":
			default:
				if !transcript.add(name, "user") {
					return false
				}
			}
			return transcript.walk(value, "", 0, true)
		})
		return transcript.complete
	})
	transcript.sortedFields(root, func(key string, value ojson.Result) bool {
		switch key {
		case "model", "stream", "state", "questions":
			return true
		}
		return transcript.add(key, "user") && transcript.walk(value, key, 0, true)
	})
	transcript.walk(state, "state", 0, true)
}

func (input PromptGuardInput) systemOne() bool {
	return input.Format == "task" && (input.Path == "/v1/systemone" || input.Path == "/typesafe/v1/systemone" || input.Path == "/v1/tasks/typesafe")
}

func (input PromptGuardInput) protocol() string {
	switch {
	case input.Realtime:
		return "openai_realtime"
	case input.systemOne():
		return "typesafe_systemone"
	case input.Format == "openai" && strings.HasSuffix(input.Path, "/chat/completions"):
		return "openai_chat_completions"
	case input.Format == "openai" && strings.HasSuffix(input.Path, "/completions"):
		return "openai_completions"
	case input.Format == "claude":
		return "anthropic_messages"
	case input.Format == "openai_image":
		return "openai_images"
	case input.Format == "embedding":
		return "openai_embeddings"
	default:
		return input.Format
	}
}

func (transcript *promptGuardTranscript) dialogue(format string, root ojson.Result) bool {
	switch format {
	case "claude", "openai":
		var system, messages ojson.Result
		readPromptGuardMembers(root, promptGuardMember{"system", &system}, promptGuardMember{"messages", &messages})
		transcript.content(system, "system")
		transcript.messages(messages, "")
	case "openai_responses", "openai_responses_compaction":
		var instructions, input ojson.Result
		readPromptGuardMembers(root, promptGuardMember{"instructions", &instructions}, promptGuardMember{"input", &input})
		transcript.content(instructions, "system")
		transcript.messages(input, "user")
	case "openai_alpha_search":
		var messages, instructions, input ojson.Result
		readPromptGuardMembers(root, promptGuardMember{"messages", &messages}, promptGuardMember{"instructions", &instructions}, promptGuardMember{"input", &input})
		transcript.messages(messages, "")
		if !transcript.foundText {
			transcript.content(instructions, "system")
			transcript.messages(input, "user")
		}
		if !transcript.foundText {
			transcript.gemini(root)
		}
	case "gemini":
		transcript.gemini(root)
	default:
		return false
	}
	return true
}

func (transcript *promptGuardTranscript) extract(input PromptGuardInput, root ojson.Result) {
	switch {
	case input.systemOne():
		transcript.systemOne(root)
	case transcript.dialogue(input.Format, root):
		if !transcript.foundText {
			switch input.Format {
			case "claude", "openai":
				transcript.walk(promptGuardMemberValue(root, "prompt"), "prompt", 0, false)
			case "openai_alpha_search":
				transcript.walk(root, "", 0, false)
			}
		}
	case input.Format == "openai_audio" && input.Path == "/v1/audio/speech":
		var instructions, textInput, text, prompt ojson.Result
		readPromptGuardMembers(root, promptGuardMember{"instructions", &instructions}, promptGuardMember{"input", &textInput},
			promptGuardMember{"text", &text}, promptGuardMember{"prompt", &prompt})
		transcript.content(instructions, "system")
		for _, value := range [...]ojson.Result{textInput, text, prompt} {
			if value.Type == ojson.String {
				transcript.add(value.Str, "user")
				break
			}
		}
	case input.Format == "embedding":
		value := promptGuardMemberValue(root, "input")
		if value.IsArray() {
			value.ForEach(func(_, item ojson.Result) bool { return transcript.add(item.Str, "user") })
		} else {
			transcript.add(value.Str, "user")
		}
	default:
		transcript.walk(root, "", 0, false)
	}
}

type promptGuardText struct {
	parts        []promptGuardPart
	messageCount int
}

type promptGuardPart struct {
	bytes, runes int
	fragments    iter.Seq[string]
}

func promptGuardStringPart(text string) promptGuardPart {
	return promptGuardPart{bytes: len(text), runes: utf8.RuneCountInString(text), fragments: func(yield func(string) bool) { yield(text) }}
}

func promptGuardTextFromStrings(parts ...string) promptGuardText {
	text := promptGuardText{parts: make([]promptGuardPart, 0, len(parts))}
	for _, part := range parts {
		text.parts = append(text.parts, promptGuardStringPart(part))
	}
	return text
}

func (text promptGuardText) fragments(yield func(string) bool) {
	for index, part := range text.parts {
		if index > 0 && !yield("\n\n") {
			return
		}
		for fragment := range part.fragments {
			if !yield(fragment) {
				return
			}
		}
	}
}

func (text promptGuardText) length() (bytes, runes int) {
	if len(text.parts) > 1 {
		bytes = 2 * (len(text.parts) - 1)
		runes = bytes
	}
	for _, part := range text.parts {
		bytes += part.bytes
		runes += part.runes
	}
	return bytes, runes
}

func promptGuardChunks(parts []promptGuardPart, limit int) iter.Seq2[string, int] {
	return func(yield func(string, int) bool) {
		for _, part := range parts {
			var chunk strings.Builder
			count := 0
			for fragment := range part.fragments {
				start := 0
				for offset := range fragment {
					if count == limit {
						chunk.WriteString(fragment[start:offset])
						if !yield(chunk.String(), count) {
							return
						}
						chunk.Reset()
						count, start = 0, offset
					}
					count++
				}
				chunk.WriteString(fragment[start:])
			}
			if count > 0 && !yield(chunk.String(), count) {
				return
			}
		}
	}
}

type promptGuardSegmentReader func(visit func(text, role string) bool) bool

type promptGuardSegmentSpan struct{ start, end, bytes, runes int }

func (span *promptGuardSegmentSpan) append(index, byteCount, runeCount int, extend bool) {
	if extend {
		span.bytes += 2
		span.runes += 2
	} else {
		*span = promptGuardSegmentSpan{start: index}
	}
	span.end = index + 1
	span.bytes += byteCount
	span.runes += runeCount
}

func (span promptGuardSegmentSpan) part(read promptGuardSegmentReader, omit int) promptGuardPart {
	return promptGuardPart{bytes: span.bytes, runes: span.runes, fragments: func(yield func(string) bool) {
		index, first := 0, true
		read(func(text, _ string) bool {
			keep := index >= span.start && index < span.end && index != omit
			index++
			if !keep {
				return index < span.end
			}
			if !first && !yield("\n\n") {
				return false
			}
			first = false
			return yield(text) && index < span.end
		})
	}}
}

func promptGuardOutputRole(role string) bool {
	return role == "assistant" || role == "model"
}

func planPromptGuardInput(ctx context.Context, input PromptGuardInput, latestOnly bool) (promptGuardText, bool) {
	if len(input.Body) == 0 {
		return promptGuardText{}, true
	}
	if !ojson.ValidBytes(input.Body) {
		return promptGuardText{}, false
	}
	root := ojson.GetBytesNoCopy(input.Body, "@this")
	if input.systemOne() && input.Form {
		request := promptGuardMemberValue(root, "request").Str
		if !ojson.Valid(request) {
			return promptGuardText{}, false
		}
		root = ojson.Parse(request)
	}
	read := promptGuardSegmentReader(func(visit func(string, string) bool) bool {
		transcript := promptGuardTranscript{complete: true, visit: func(text, role string) bool {
			return ctx.Err() == nil && visit(text, role)
		}}
		transcript.extract(input, root)
		return transcript.complete
	})
	var user, output, precedingOutput promptGuardSegmentSpan
	var newestText, previousRole string
	var count, byteCount, runeCount, newestRunes int
	newest, sawUser := -1, false
	complete := read(func(text, role string) bool {
		runes := utf8.RuneCountInString(text)
		if latestOnly {
			switch {
			case role == "user":
				if previousRole != "user" {
					precedingOutput = output
				}
				user.append(count, len(text), runes, previousRole == "user")
			case promptGuardOutputRole(role):
				output.append(count, len(text), runes, promptGuardOutputRole(previousRole))
			}
		}
		if role == "user" || !sawUser {
			newest, newestText, newestRunes = count, text, runes
			sawUser = role == "user"
		}
		count++
		byteCount += len(text)
		runeCount += runes
		previousRole = role
		return true
	})
	if !complete || count == 0 {
		return promptGuardText{}, complete
	}
	text := promptGuardText{messageCount: count}
	if latestOnly && sawUser {
		text.parts = []promptGuardPart{user.part(read, -1)}
		text.messageCount = 1
		if precedingOutput.end > 0 {
			text.parts = append(text.parts, precedingOutput.part(read, -1))
			text.messageCount += precedingOutput.end - precedingOutput.start
		}
		return text, true
	}
	text.parts = []promptGuardPart{promptGuardStringPart(newestText)}
	if count > 1 {
		separators := 2 * (count - 2)
		remaining := promptGuardSegmentSpan{end: count, bytes: byteCount - len(newestText) + separators, runes: runeCount - newestRunes + separators}
		text.parts = append(text.parts, remaining.part(read, newest))
	}
	return text, true
}
