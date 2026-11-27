package jsplugin

import (
	"context"
	"crypto/sha256"
	"encoding"
	"hash"
	"io"
	"iter"
	"strings"

	"github.com/QuantumNous/new-api/common"
)

type ModerationObservationInput struct {
	view *moderationPreparedInput
	form bool
}

func PrepareModerationObservationInput(ctx context.Context, request TransformRequest, transform TransformContext) (*ModerationObservationInput, error) {
	if err := request.prepareModerationInput(ctx, &transform, true); err != nil || request.moderationPrepared == nil {
		return nil, err
	}
	return &ModerationObservationInput{view: request.moderationPrepared, form: request.Form}, nil
}

func (input *ModerationObservationInput) SelectsAttachment(path string) bool {
	return input.view.selectsAttachment(path)
}

func (input *ModerationObservationInput) RetainedBytes() int {
	return len(input.view.text) + 1024
}

func (input *ModerationObservationInput) Retain(ctx context.Context) (TransformRequest, error) {
	retained := &moderationPreparedInput{
		selected: input.view.selected, text: strings.Clone(input.view.text), truncated: input.view.truncated, retainedMedia: true,
	}
	if retained.truncated {
		hasher := sha256.New()
		if err := hashModerationParts(ctx, hasher, input.view.normalizedParts(ctx, false)); err != nil {
			return TransformRequest{}, err
		}
		state, err := hasher.(encoding.BinaryMarshaler).MarshalBinary()
		if err != nil {
			return TransformRequest{}, err
		}
		retained.semanticState = state
	}
	return TransformRequest{Body: []byte(`{}`), Form: input.form, moderationPrepared: retained}, ctx.Err()
}

func hashModerationParts(ctx context.Context, hasher hash.Hash, parts iter.Seq[string]) error {
	for part := range parts {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, _ = io.WriteString(hasher, part)
	}
	return ctx.Err()
}

func (request *TransformRequest) moderationSemanticDigest(ctx context.Context, text string) ([sha256.Size]byte, bool, error) {
	var digest [sha256.Size]byte
	if request != nil {
		if view := request.moderationPrepared; view != nil && view.truncated {
			suffix, matched := strings.CutPrefix(text, view.text)
			if !matched || (suffix != "" && !strings.HasPrefix(suffix, " ")) {
				return digest, false, nil
			}
			hasher := sha256.New()
			if view.retainedMedia {
				if err := hasher.(encoding.BinaryUnmarshaler).UnmarshalBinary(view.semanticState); err != nil {
					return digest, false, err
				}
			} else if err := hashModerationParts(ctx, hasher, view.normalizedParts(ctx, false)); err != nil {
				return digest, false, err
			}
			_, _ = io.WriteString(hasher, suffix)
			hasher.Sum(digest[:0])
			return digest, true, ctx.Err()
		}
		if view := request.moderationPlainText; view != nil {
			if view.preview != text {
				return digest, false, nil
			}
			hasher := sha256.New()
			if err := hashModerationParts(ctx, hasher, moderationNormalizedParts(view.source)); err != nil {
				return digest, false, err
			}
			hasher.Sum(digest[:0])
			return digest, true, nil
		}
	}
	return sha256.Sum256(common.StringToByteSlice(text)), true, ctx.Err()
}
