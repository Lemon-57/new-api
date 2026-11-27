package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
)

const maxPromptGuardAuditInputRunes = 65536
const promptGuardAuditInputPurpose = "audit-input"

func (audit *ModerationAudit) capturePromptGuardInput(text promptGuardText) string {
	var fingerprint hash.Hash
	if len(common.CryptoSecret) >= 16 {
		fingerprint = hmac.New(sha256.New, []byte(common.CryptoSecret))
		_, _ = io.WriteString(fingerprint, "content-moderation/prompt-fingerprint/v1\x00")
	}
	value, complete := text.auditInput(fingerprint)
	if !complete {
		return ""
	}
	if fingerprint != nil {
		audit.event.PromptHash = hex.EncodeToString(fingerprint.Sum(nil))
	}
	if audit.options.KeepExcerpt {
		audit.event.InputExcerpt = redactedPromptGuardPreview(value)
	}
	return value
}

func (text promptGuardText) auditInput(fingerprint hash.Hash) (string, bool) {
	var prefix strings.Builder
	seenBytes, seenRunes, lastNonSpace := 0, 0, 0
	for fragment := range text.fragments {
		seenBytes += len(fragment)
		if fingerprint != nil {
			const writeWindow = 8192
			for offset := 0; offset < len(fragment); offset += writeWindow {
				_, _ = io.WriteString(fingerprint, fragment[offset:min(offset+writeWindow, len(fragment))])
			}
		}
		if lastNonSpace > maxPromptGuardAuditInputRunes {
			continue
		}
		for _, character := range fragment {
			space := unicode.IsSpace(character)
			if character == 0 || (seenRunes == 0 && space) {
				continue
			}
			seenRunes++
			if seenRunes <= maxPromptGuardAuditInputRunes {
				prefix.WriteRune(character)
			}
			if !space {
				lastNonSpace = seenRunes
				if lastNonSpace > maxPromptGuardAuditInputRunes {
					if fingerprint == nil {
						return prefix.String() + "…", true
					}
					break
				}
			}
		}
	}
	if bytes, _ := text.length(); seenBytes != bytes {
		return "", false
	}
	if lastNonSpace > maxPromptGuardAuditInputRunes {
		return prefix.String() + "…", true
	}
	return strings.TrimSpace(prefix.String()), true
}

func retainPromptGuardAuditInput(event *model.ContentModerationAudit, input string) {
	if event.Decision == model.ModerationAuditFailure {
		return
	}
	text := strings.TrimSpace(strings.ReplaceAll(input, "\x00", ""))
	if text == "" {
		return
	}
	secret, err := promptGuardCipher(promptGuardAuditInputPurpose)
	if err != nil {
		return
	}
	clipped := auditClip(text, maxPromptGuardAuditInputRunes)
	if len(clipped) < len(text) {
		clipped += "…"
	}
	event.FullPromptCiphertext = secret.Seal(nil, nil, []byte(clipped), []byte(event.EventKey))
}

func ReadPromptGuardAuditInput(ctx context.Context, auditID int) (string, error) {
	eventKey, sealed, err := model.ReadPromptGuardAuditInput(ctx, auditID, time.Now().Unix())
	if err != nil {
		return "", err
	}
	secret, err := promptGuardCipher(promptGuardAuditInputPurpose)
	if err != nil {
		return "", err
	}
	if len(sealed) <= secret.Overhead() || len(sealed) > (maxPromptGuardAuditInputRunes+1)*utf8.UTFMax+secret.Overhead() {
		return "", errors.New("invalid stored prompt guard input")
	}
	text, err := secret.Open(nil, nil, sealed, []byte(eventKey))
	if err != nil || !utf8.Valid(text) {
		return "", errors.New("invalid stored prompt guard input")
	}
	return string(text), nil
}
