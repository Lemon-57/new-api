package jsplugin

import (
	"mime"
	"net/url"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/QuantumNous/new-api/relay/requestplugin"
)

func googleVideoModerationInput(provider string, body []byte, endpoint string) *requestplugin.ConvertedTaskModerationInput {
	target, err := url.Parse(endpoint)
	root := ojson.GetBytesNoCopy(body, "@this")
	if err != nil || !root.IsObject() {
		return nil
	}
	review := &requestplugin.ConvertedTaskModerationInput{}
	var prompts []string
	switch {
	case strings.HasSuffix(target.Path, ":predictLongRunning"):
		instances := root.Get("instances")
		if !instances.IsArray() {
			return nil
		}
		for _, instance := range instances.Array() {
			if prompt := instance.Get("prompt"); prompt.Type == ojson.String {
				prompts = append(prompts, prompt.Str)
			}
			if image := instance.Get("image"); image.Exists() && image.Type != ojson.Null {
				if provider == "google" {
					image = image.Get("inlineData")
					addGoogleVideoModerationImage(review, image.Get("mimeType"), image.Get("data"))
				} else {
					addGoogleVideoModerationImage(review, image.Get("mimeType"), image.Get("bytesBase64Encoded"))
				}
			}
		}
		review.NegativePrompt = root.Get("parameters.negativePrompt").Str
	case provider == "vertex-ai" && strings.HasSuffix(target.Path, "/interactions"):
		input := root.Get("input")
		if !input.IsArray() {
			return nil
		}
		for _, item := range input.Array() {
			switch item.Get("type").Str {
			case "text":
				if text := item.Get("text"); text.Type == ojson.String {
					prompts = append(prompts, text.Str)
				} else {
					review.UncheckedMedia = true
				}
			case "image":
				addGoogleVideoModerationImage(review, item.Get("mime_type"), item.Get("data"))
			default:
				review.UncheckedMedia = true
			}
		}
	default:
		return nil
	}
	review.Prompt = strings.Join(prompts, "\n")
	return review
}

func addGoogleVideoModerationImage(review *requestplugin.ConvertedTaskModerationInput, mediaType, payload ojson.Result) {
	imageType, _, err := mime.ParseMediaType(mediaType.Str)
	if err != nil || !strings.HasPrefix(imageType, "image/") || payload.Type != ojson.String || strings.TrimSpace(payload.Str) == "" {
		review.UncheckedMedia = true
		return
	}
	review.Images = append(review.Images, "data:"+imageType+";base64,"+payload.Str)
}
