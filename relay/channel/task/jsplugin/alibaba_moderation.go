package jsplugin

import (
	"net/url"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/QuantumNous/new-api/relay/requestplugin"
)

func alibabaModerationInput(body []byte, endpoint string) *requestplugin.ConvertedTaskModerationInput {
	var review requestplugin.ConvertedTaskModerationInput
	target, err := url.Parse(endpoint)
	root := ojson.GetBytesNoCopy(body, "@this")
	input := root.Get("input")
	if err != nil || !input.IsObject() {
		return nil
	}
	var images []string
	prompt := input.Get("prompt").Str
	path := target.Path
	switch {
	case strings.HasSuffix(path, "/multimodal-generation/generation"), strings.HasSuffix(path, "/image-generation/generation"):
		var captions []string
		for _, message := range input.Get("messages").Array() {
			if message.Get("role").Str != "user" {
				continue
			}
			for _, part := range message.Get("content").Array() {
				if text := part.Get("text").Str; text != "" {
					captions = append(captions, text)
				}
				if image := part.Get("image").Str; image != "" {
					images = append(images, image)
				}
			}
		}
		prompt = strings.Join(captions, " ")
	case strings.HasSuffix(path, "/image2image/image-synthesis"):
		if inputs := input.Get("images"); inputs.IsArray() {
			for _, image := range inputs.Array() {
				if image.Str != "" {
					images = append(images, image.Str)
				}
			}
		} else {
			for _, field := range [...]string{"base_image_url", "mask_image_url"} {
				if image := input.Get(field).Str; image != "" {
					images = append(images, image)
				}
			}
		}
	case strings.HasSuffix(path, "/video-synthesis"):
		for _, field := range [...]string{"img_url", "image_url", "first_frame_url", "last_frame_url"} {
			if image := input.Get(field).Str; image != "" {
				images = append(images, image)
			}
		}
		for _, media := range input.Get("media").Array() {
			switch media.Get("type").Str {
			case "first_frame", "last_frame", "reference_image":
				if image := media.Get("url").Str; image != "" {
					images = append(images, image)
				}
			default:
				review.UncheckedMedia = true
			}
		}
		review.UncheckedMedia = review.UncheckedMedia || input.Get("audio_url").Str != ""
	case strings.HasSuffix(path, "/text2image/image-synthesis"):
	default:
		return nil
	}
	negativePrompt := input.Get("negative_prompt").Str
	if negativePrompt == "" {
		negativePrompt = root.Get("parameters.negative_prompt").Str
	}
	review.Prompt, review.NegativePrompt, review.Images = prompt, negativePrompt, images
	return &review
}
