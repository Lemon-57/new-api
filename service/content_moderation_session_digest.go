package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxCyberJSONValueMembers = 4096

type cyberTranscriptHistory struct {
	prefixes      [][sha256.Size]byte
	priorUserTurn int
	complete      bool
}

func cyberHistoryFields(fields map[string]cyberJSONField) (cyberJSONField, cyberJSONField) {
	instructions, present := fields["instructions"]
	if !present {
		instructions = fields["system"]
	}
	transcript, present := fields["messages"]
	if !present {
		transcript = fields["input"]
	}
	return instructions, transcript
}

func summarizeCyberTranscript(ctx context.Context, source io.ReaderAt, instructions, transcript cyberJSONField) cyberTranscriptHistory {
	if transcript.size() <= 0 {
		return cyberTranscriptHistory{}
	}
	ctx, cancel := context.WithTimeout(ctx, cyberHistoryScanTimeout)
	defer cancel()
	scanner := cyberJSONScanner{buffer: bufio.NewReaderSize(bytes.NewReader(nil), 32<<10)}
	read := func(span cyberJSONSpan) (cyberJSONValue, bool) {
		scanner.section = io.NewSectionReader(source, span.start, span.size())
		scanner.buffer.Reset(cyberJSONStream{ctx, scanner.section})
		remaining := maxCyberJSONValueMembers
		value, valid := scanner.digestValue(0, &remaining)
		return value, valid && scanner.offset() == span.size() && ctx.Err() == nil
	}
	digest := sha256.New()
	_, _ = io.WriteString(digest, "moderation/cyber-transcript/v2\x00")
	if instructions.size() > 0 {
		contextValue, valid := read(instructions.cyberJSONSpan)
		if !valid {
			return cyberTranscriptHistory{}
		}
		_, _ = digest.Write([]byte{1})
		_, _ = digest.Write(contextValue.digest[:])
	} else {
		_, _ = digest.Write([]byte{0})
	}
	if !transcript.array {
		value, valid := read(transcript.cyberJSONSpan)
		if !valid || !value.text || !value.textPresent {
			return cyberTranscriptHistory{}
		}
		_, _ = digest.Write(value.digest[:])
		var prefix [sha256.Size]byte
		digest.Sum(prefix[:0])
		return cyberTranscriptHistory{prefixes: [][sha256.Size]byte{prefix}, complete: true}
	}
	history := cyberTranscriptHistory{prefixes: make([][sha256.Size]byte, 0, len(transcript.items))}
	sawModel := false
	for _, item := range transcript.items {
		value, valid := read(item)
		if !valid {
			return history
		}
		if sawModel && cyberStartsUserTurn(value.role, value.kind, value.userContent) {
			history.priorUserTurn = len(history.prefixes)
		}
		sawModel = sawModel || cyberModelGenerated(value.role, value.kind)
		_, _ = digest.Write(value.digest[:])
		var prefix [sha256.Size]byte
		digest.Sum(prefix[:0])
		history.prefixes = append(history.prefixes, prefix)
	}
	history.complete = !transcript.incomplete && ctx.Err() == nil
	return history
}

type cyberJSONValue struct {
	digest      [sha256.Size]byte
	label       string
	role        string
	kind        string
	text        bool
	textPresent bool
	array       bool
	userContent bool
}

type cyberJSONFieldDigest struct {
	key, value [sha256.Size]byte
}

func (scanner *cyberJSONScanner) digestValue(depth int, remaining *int) (cyberJSONValue, bool) {
	if depth > 32 || *remaining <= 0 {
		return cyberJSONValue{}, false
	}
	*remaining--
	scanner.space()
	var result cyberJSONValue
	switch scanner.peek() {
	case '"':
		scanner.next()
		return scanner.digestString()
	case '{':
		scanner.next()
		var fields []cyberJSONFieldDigest
		scanner.space()
		if scanner.peek() == '}' {
			scanner.next()
		} else {
			for {
				if scanner.nextNonSpace() != '"' {
					return cyberJSONValue{}, false
				}
				key, valid := scanner.digestString()
				if !valid || scanner.nextNonSpace() != ':' {
					return cyberJSONValue{}, false
				}
				value, valid := scanner.digestValue(depth+1, remaining)
				if !valid {
					return cyberJSONValue{}, false
				}
				fields = append(fields, cyberJSONFieldDigest{key: key.digest, value: value.digest})
				switch key.label {
				case "role":
					result.role = strings.ToLower(strings.TrimSpace(value.label))
				case "type":
					result.kind = strings.ToLower(strings.TrimSpace(value.label))
				case "content":
					result.userContent = !value.array || value.userContent
				}
				separator := scanner.nextNonSpace()
				if separator == '}' {
					break
				}
				if separator != ',' {
					return cyberJSONValue{}, false
				}
			}
		}
		slices.SortFunc(fields, func(left, right cyberJSONFieldDigest) int { return bytes.Compare(left.key[:], right.key[:]) })
		digest := sha256.New()
		_, _ = digest.Write([]byte{'{'})
		for index, field := range fields {
			if index > 0 && field.key == fields[index-1].key {
				return cyberJSONValue{}, false
			}
			_, _ = digest.Write(field.key[:])
			_, _ = digest.Write(field.value[:])
		}
		digest.Sum(result.digest[:0])
	case '[':
		scanner.next()
		digest := sha256.New()
		_, _ = digest.Write([]byte{'['})
		result.array = true
		scanner.space()
		if scanner.peek() == ']' {
			scanner.next()
		} else {
			for {
				item, valid := scanner.digestValue(depth+1, remaining)
				if !valid {
					return cyberJSONValue{}, false
				}
				_, _ = digest.Write(item.digest[:])
				result.userContent = result.userContent || !cyberToolResult(item.kind)
				separator := scanner.nextNonSpace()
				if separator == ']' {
					break
				}
				if separator != ',' {
					return cyberJSONValue{}, false
				}
			}
		}
		digest.Sum(result.digest[:0])
	default:
		start := scanner.offset()
		if !scanner.value(depth) {
			return cyberJSONValue{}, false
		}
		digest := sha256.New()
		_, _ = digest.Write([]byte{'='})
		var buffer [256]byte
		for end := scanner.offset(); start < end; {
			block := buffer[:min(int64(len(buffer)), end-start)]
			if _, err := scanner.section.ReadAt(block, start); err != nil {
				return cyberJSONValue{}, false
			}
			_, _ = digest.Write(block)
			start += int64(len(block))
		}
		digest.Sum(result.digest[:0])
	}
	return result, true
}

func (scanner *cyberJSONScanner) digestString() (cyberJSONValue, bool) {
	result := cyberJSONValue{text: true}
	digest := sha256.New()
	_, _ = digest.Write([]byte{'"'})
	var label [64]byte
	var tail [utf8.UTFMax]byte
	labelSize, tailSize := 0, 0
	valid := scanner.decodeStringTail(func(fragment []byte) bool {
		_, _ = digest.Write(fragment)
		if labelSize < len(label) {
			copy(label[labelSize:], fragment)
		}
		labelSize += len(fragment)
		if result.textPresent {
			return true
		}
		for tailSize > 0 && len(fragment) > 0 {
			tail[tailSize] = fragment[0]
			tailSize++
			fragment = fragment[1:]
			if utf8.FullRune(tail[:tailSize]) {
				character, _ := utf8.DecodeRune(tail[:tailSize])
				if !unicode.IsSpace(character) {
					result.textPresent = true
					return true
				}
				tailSize = 0
			}
		}
		for len(fragment) > 0 {
			if !utf8.FullRune(fragment) {
				tailSize = copy(tail[:], fragment)
				return true
			}
			character, size := utf8.DecodeRune(fragment)
			if !unicode.IsSpace(character) {
				result.textPresent = true
				return true
			}
			fragment = fragment[size:]
		}
		return true
	})
	if !valid {
		return cyberJSONValue{}, false
	}
	if labelSize <= len(label) {
		result.label = string(label[:labelSize])
	}
	digest.Sum(result.digest[:0])
	return result, true
}
