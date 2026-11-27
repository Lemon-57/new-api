package service

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/tidwall/gjson"
)

type ModerationCyberInput struct {
	body       []byte
	model      string
	cacheKey   string
	incomplete bool
	history    cyberTranscriptHistory
}

func PrepareModerationCyberInput(ctx context.Context, body []byte) ModerationCyberInput {
	if len(body) > MaxCyberTranscriptBytes {
		return projectModerationCyberInput(ctx, bytes.NewReader(body), int64(len(body)))
	}
	if !gjson.ValidBytes(body) {
		return ModerationCyberInput{}
	}
	return ModerationCyberInput{body: body}
}

func ReadModerationCyberInput(ctx context.Context, storage common.BodyStorage) ModerationCyberInput {
	if !storage.IsDisk() || storage.Size() <= MaxCyberTranscriptBytes {
		body, err := storage.Bytes()
		if err != nil {
			return ModerationCyberInput{}
		}
		return PrepareModerationCyberInput(ctx, body)
	}
	reader, err := storage.NewReader()
	if err != nil {
		return ModerationCyberInput{}
	}
	defer reader.Close()
	source, ok := reader.(io.ReaderAt)
	if !ok {
		return ModerationCyberInput{}
	}
	return projectModerationCyberInput(ctx, source, storage.Size())
}

func (input ModerationCyberInput) Model() string {
	if input.model != "" {
		return input.model
	}
	return gjson.GetBytes(input.body, "model").Str
}

func (input ModerationCyberInput) promptCacheKey() string {
	if input.cacheKey != "" {
		return input.cacheKey
	}
	return gjson.GetBytes(input.body, "prompt_cache_key").Str
}

func projectModerationCyberInput(ctx context.Context, source io.ReaderAt, size int64) ModerationCyberInput {
	fields := readCyberJSONFields(ctx, source, size)
	if fields == nil {
		return ModerationCyberInput{}
	}
	readMetadata := func(name string, limit int64) string {
		field := fields[name]
		if field.size() == 0 || field.size() > 6*limit+2 {
			return ""
		}
		value := make([]byte, field.size())
		if _, err := source.ReadAt(value, field.start); err != nil {
			return ""
		}
		text := gjson.ParseBytes(value).Str
		if int64(len(strings.TrimSpace(text))) > limit {
			return ""
		}
		return text
	}
	input := ModerationCyberInput{model: readMetadata("model", 512), cacheKey: readMetadata("prompt_cache_key", 1024)}
	instructions, transcript := cyberHistoryFields(fields)
	if transcript.size() == 0 {
		return input
	}
	const contextPrefix = `"instructions":`
	const transcriptPrefix = `"input":`
	length := int64(2 + len(transcriptPrefix))
	if instructions.size() > 0 {
		length += int64(len(contextPrefix)+1) + instructions.size()
	}
	items := transcript.items
	if transcript.array {
		length += 2
		for index, item := range items {
			separator := int64(0)
			if index != 0 {
				separator = 1
			}
			if length+separator+item.size() > MaxCyberTranscriptBytes {
				items = items[:index]
				break
			}
			length += separator + item.size()
		}
	} else {
		length += transcript.size()
	}
	input.incomplete = length > MaxCyberTranscriptBytes || transcript.incomplete || len(items) != len(transcript.items)
	if input.incomplete && ctx.Err() == nil {
		scan, cancel := context.WithTimeout(ctx, cyberHistoryScanTimeout)
		input.history = summarizeCyberTranscript(scan, source, instructions, transcript)
		if length > MaxCyberTranscriptBytes || len(items) != len(transcript.items) {
			if body, count := compactCyberPrefix(scan, source, instructions, transcript); len(body) > 0 && (length > MaxCyberTranscriptBytes || count > len(items)) {
				if len(body) < cap(body)/2 {
					body = bytes.Clone(body)
				}
				input.body = body
				input.incomplete = transcript.incomplete || (transcript.array && count != len(transcript.items))
				cancel()
				return input
			}
		}
		cancel()
	}
	if length > MaxCyberTranscriptBytes || (transcript.array && len(items) == 0) || ctx.Err() != nil {
		return input
	}
	body := make([]byte, 0, length)
	appendValue := func(span cyberJSONSpan) bool {
		if ctx.Err() != nil {
			return false
		}
		start := len(body)
		body = body[:start+int(span.size())]
		_, err := source.ReadAt(body[start:], span.start)
		return err == nil
	}
	body = append(body, '{')
	if instructions.size() > 0 {
		body = append(body, contextPrefix...)
		if !appendValue(instructions.cyberJSONSpan) {
			return input
		}
		body = append(body, ',')
	}
	body = append(body, transcriptPrefix...)
	if transcript.array {
		body = append(body, '[')
		for index, item := range items {
			if index != 0 {
				body = append(body, ',')
			}
			if !appendValue(item) {
				return input
			}
		}
		body = append(body, ']')
	} else if !appendValue(transcript.cyberJSONSpan) {
		return input
	}
	input.body = append(body, '}')
	return input
}

const cyberHistoryScanTimeout = 100 * time.Millisecond

func compactCyberPrefix(ctx context.Context, source io.ReaderAt, instructions, transcript cyberJSONField) ([]byte, int) {
	if ctx.Err() != nil {
		return nil, 0
	}
	const closingBytes = 2
	const transcriptKey = `"input":`
	body := make([]byte, 0, MaxCyberTranscriptBytes)
	body = append(body, '{')
	scanner := cyberJSONScanner{buffer: bufio.NewReaderSize(bytes.NewReader(nil), 32<<10)}
	appendSpan := func(span cyberJSONSpan, limit int) bool {
		if ctx.Err() != nil {
			return false
		}
		scanner.section = io.NewSectionReader(source, span.start, span.size())
		scanner.buffer.Reset(cyberJSONStream{ctx, scanner.section})
		for {
			value := scanner.nextNonSpace()
			if value == 0 {
				return scanner.offset() == span.size() && ctx.Err() == nil
			}
			if len(body) >= limit {
				return false
			}
			body = append(body, value)
			if value == '"' {
				complete := scanner.decodeStringTail(func(fragment []byte) bool {
					var ok bool
					body, ok = appendCyberStringFragment(body, fragment, limit)
					return ok
				})
				if !complete || len(body) >= limit {
					return false
				}
				body = append(body, '"')
			}
		}
	}
	if instructions.size() > 0 {
		body = append(body, `"system":`...)
		if !appendSpan(instructions.cyberJSONSpan, MaxCyberTranscriptBytes-closingBytes-len(transcriptKey)-2) {
			return nil, 0
		}
		body = append(body, ',')
	}
	body = append(body, transcriptKey...)
	if !transcript.array {
		if !appendSpan(transcript.cyberJSONSpan, MaxCyberTranscriptBytes-1) {
			return nil, 0
		}
		return append(body, '}'), 1
	}
	body = append(body, '[')
	count := 0
	for _, item := range transcript.items {
		start := len(body)
		if count != 0 {
			if len(body) >= MaxCyberTranscriptBytes-closingBytes {
				break
			}
			body = append(body, ',')
		}
		if !appendSpan(item, MaxCyberTranscriptBytes-closingBytes) {
			body = body[:start]
			break
		}
		count++
	}
	if count == 0 {
		return nil, 0
	}
	return append(body, ']', '}'), count
}

func appendCyberStringFragment(output, fragment []byte, limit int) ([]byte, bool) {
	const hex = "0123456789abcdef"
	for _, value := range fragment {
		switch value {
		case '\\', '"', '\b', '\f', '\n', '\r', '\t':
			if len(output)+2 > limit {
				return output, false
			}
			switch value {
			case '\b':
				value = 'b'
			case '\f':
				value = 'f'
			case '\n':
				value = 'n'
			case '\r':
				value = 'r'
			case '\t':
				value = 't'
			}
			output = append(output, '\\', value)
		default:
			if value < 0x20 {
				if len(output)+6 > limit {
					return output, false
				}
				output = append(output, '\\', 'u', '0', '0', hex[value>>4], hex[value&15])
				continue
			}
			if len(output) >= limit {
				return output, false
			}
			output = append(output, value)
		}
	}
	return output, true
}

type cyberJSONSpan struct{ start, end int64 }

func (span cyberJSONSpan) size() int64 { return span.end - span.start }

type cyberJSONField struct {
	cyberJSONSpan
	items      []cyberJSONSpan
	array      bool
	incomplete bool
}

type cyberJSONStream struct {
	ctx context.Context
	io.Reader
}

func (stream cyberJSONStream) Read(buffer []byte) (int, error) {
	if err := stream.ctx.Err(); err != nil {
		return 0, err
	}
	return stream.Reader.Read(buffer)
}

type cyberJSONScanner struct {
	section *io.SectionReader
	buffer  *bufio.Reader
}

func readCyberJSONFields(ctx context.Context, source io.ReaderAt, size int64) map[string]cyberJSONField {
	section := io.NewSectionReader(source, 0, size)
	scanner := cyberJSONScanner{section: section, buffer: bufio.NewReaderSize(cyberJSONStream{ctx, section}, 32<<10)}
	if scanner.nextNonSpace() != '{' {
		return nil
	}
	fields := make(map[string]cyberJSONField, 6)
	scanner.space()
	if scanner.peek() == '}' {
		return nil
	}
	var keyBytes [128]byte
	for {
		start := scanner.offset()
		if scanner.next() != '"' || !scanner.stringTail() {
			return nil
		}
		var name string
		if length := scanner.offset() - start; length <= int64(len(keyBytes)) {
			if _, err := source.ReadAt(keyBytes[:length], start); err != nil {
				return nil
			}
			name = gjson.ParseBytes(keyBytes[:length]).Str
		}
		if scanner.nextNonSpace() != ':' {
			return nil
		}
		scanner.space()
		field := cyberJSONField{cyberJSONSpan: cyberJSONSpan{start: scanner.offset()}}
		switch name {
		case "messages", "input", "instructions", "system", "prompt_cache_key", "model":
			if _, duplicate := fields[name]; duplicate {
				return nil
			}
			if (name == "messages" || name == "input") && scanner.peek() == '[' {
				field.array = true
				scanner.next()
				if !scanner.container(']', 1, &field) {
					return nil
				}
			} else if !scanner.value(1) {
				return nil
			}
			field.end = scanner.offset()
			fields[name] = field
		default:
			if !scanner.value(1) {
				return nil
			}
		}
		switch scanner.nextNonSpace() {
		case '}':
			scanner.space()
			if scanner.offset() != size || ctx.Err() != nil {
				return nil
			}
			return fields
		case ',':
			scanner.space()
		default:
			return nil
		}
	}
}

func (scanner *cyberJSONScanner) offset() int64 {
	position, _ := scanner.section.Seek(0, io.SeekCurrent)
	return position - int64(scanner.buffer.Buffered())
}

func (scanner *cyberJSONScanner) peek() byte {
	buffer, err := scanner.buffer.Peek(1)
	if err != nil {
		return 0
	}
	return buffer[0]
}

func (scanner *cyberJSONScanner) next() byte {
	value, _ := scanner.buffer.ReadByte()
	return value
}

func (scanner *cyberJSONScanner) space() {
	for {
		switch scanner.peek() {
		case ' ', '\t', '\n', '\r':
			scanner.next()
		default:
			return
		}
	}
}

func (scanner *cyberJSONScanner) nextNonSpace() byte {
	scanner.space()
	return scanner.next()
}

func (scanner *cyberJSONScanner) stringTail() bool {
	return scanner.decodeStringTail(nil)
}

func (scanner *cyberJSONScanner) decodeStringTail(emit func([]byte) bool) bool {
	var decoded [utf8.UTFMax]byte
	for {
		if _, err := scanner.buffer.Peek(1); err != nil {
			return false
		}
		chunk, _ := scanner.buffer.Peek(scanner.buffer.Buffered())
		plain := 0
		for plain < len(chunk) && chunk[plain] >= 0x20 && chunk[plain] != '"' && chunk[plain] != '\\' {
			plain++
		}
		if emit != nil && plain > 0 && !emit(chunk[:plain]) {
			return false
		}
		_, _ = scanner.buffer.Discard(plain)
		if plain == len(chunk) {
			continue
		}
		switch scanner.next() {
		case '"':
			return true
		case '\\':
			var character rune
			switch escape := scanner.next(); escape {
			case '"', '\\', '/':
				character = rune(escape)
			case 'b':
				character = '\b'
			case 'f':
				character = '\f'
			case 'n':
				character = '\n'
			case 'r':
				character = '\r'
			case 't':
				character = '\t'
			case 'u':
				var valid bool
				character, valid = scanner.hexRune()
				if !valid {
					return false
				}
				if emit != nil && utf16.IsSurrogate(character) {
					if scanner.next() != '\\' || scanner.next() != 'u' {
						return false
					}
					low, valid := scanner.hexRune()
					if !valid {
						return false
					}
					character = utf16.DecodeRune(character, low)
					if character == utf8.RuneError {
						return false
					}
				}
			default:
				return false
			}
			if emit != nil && !emit(decoded[:utf8.EncodeRune(decoded[:], character)]) {
				return false
			}
		default:
			return false
		}
	}
}

func (scanner *cyberJSONScanner) hexRune() (rune, bool) {
	var value rune
	for range 4 {
		digit := scanner.next()
		value <<= 4
		switch {
		case digit >= '0' && digit <= '9':
			value |= rune(digit - '0')
		case digit >= 'a' && digit <= 'f':
			value |= rune(digit-'a') + 10
		case digit >= 'A' && digit <= 'F':
			value |= rune(digit-'A') + 10
		default:
			return 0, false
		}
	}
	return value, true
}

func (scanner *cyberJSONScanner) container(end byte, depth int, capture *cyberJSONField) bool {
	scanner.space()
	if scanner.peek() == end {
		scanner.next()
		return true
	}
	for {
		scanner.space()
		if end == '}' && (scanner.next() != '"' || !scanner.stringTail() || scanner.nextNonSpace() != ':') {
			return false
		}
		capturing := capture != nil && !capture.incomplete
		var start int64
		if capturing {
			start = scanner.offset()
		}
		if !scanner.value(depth + 1) {
			return false
		}
		if capturing {
			span := cyberJSONSpan{start: start, end: scanner.offset()}
			if len(capture.items) >= maxCyberTranscriptItems {
				capture.incomplete = true
			} else {
				capture.items = append(capture.items, span)
			}
		}
		separator := scanner.nextNonSpace()
		if separator == end {
			return true
		}
		if separator != ',' {
			return false
		}
	}
}

func (scanner *cyberJSONScanner) value(depth int) bool {
	if depth > 10000 {
		return false
	}
	first := scanner.nextNonSpace()
	switch first {
	case '"':
		return scanner.stringTail()
	case '{':
		return scanner.container('}', depth, nil)
	case '[':
		return scanner.container(']', depth, nil)
	case 'n', 't', 'f':
		literal := "ull"
		if first == 't' {
			literal = "rue"
		} else if first == 'f' {
			literal = "alse"
		}
		for index := range len(literal) {
			if scanner.next() != literal[index] {
				return false
			}
		}
		return true
	}
	if first == '-' {
		first = scanner.next()
	}
	if first < '0' || first > '9' {
		return false
	}
	if first != '0' {
		scanner.digits()
	}
	if scanner.peek() == '.' {
		scanner.next()
		if !scanner.digits() {
			return false
		}
	}
	if exponent := scanner.peek(); exponent == 'e' || exponent == 'E' {
		scanner.next()
		if sign := scanner.peek(); sign == '+' || sign == '-' {
			scanner.next()
		}
		return scanner.digits()
	}
	return true
}

func (scanner *cyberJSONScanner) digits() bool {
	read := false
	for digit := scanner.peek(); digit >= '0' && digit <= '9'; digit = scanner.peek() {
		scanner.next()
		read = true
	}
	return read
}
