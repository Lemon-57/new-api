package jsplugin

import (
	"net/url"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/QuantumNous/new-api/relay/requestplugin"
)

func structuredMediaModerationInput(provider string, body []byte, endpoint string) *requestplugin.ConvertedTaskModerationInput {
	target, err := url.Parse(endpoint)
	root := ojson.GetBytesNoCopy(body, "@this")
	if err != nil || !root.IsObject() {
		return nil
	}
	review := &requestplugin.ConvertedTaskModerationInput{}
	review.Prompt = root.Get("prompt").Str
	switch {
	case provider == "doubao" && strings.HasSuffix(target.Path, "/api/v3/images/generations"):
		images := root.Get("image")
		if images.IsArray() {
			for _, image := range images.Array() {
				addStructuredModerationImage(review, image)
			}
		} else if images.Exists() && images.Type != ojson.Null {
			addStructuredModerationImage(review, images)
		}
	case provider == "hailuo" && strings.HasSuffix(target.Path, "/v1/video_generation"):
		for _, field := range [...]string{"first_frame_image", "last_frame_image"} {
			if image := root.Get(field); image.Exists() && image.Type != ojson.Null {
				addStructuredModerationImage(review, image)
			}
		}
		if reference := root.Get("subject_reference"); reference.Exists() && reference.Type != ojson.Null {
			review.UncheckedMedia = true
		}
	case (provider == "doubao" && strings.HasSuffix(target.Path, "/api/v3/contents/generations/tasks")) ||
		(provider == "hailuo" && strings.HasSuffix(target.Path, "/v2/video_generation")):
		var prompts []string
		content := root.Get("content")
		if !content.IsArray() {
			review.UncheckedMedia = content.Exists()
			return review
		}
		for _, part := range content.Array() {
			switch part.Get("type").Str {
			case "text":
				if text := part.Get("text"); text.Type == ojson.String {
					prompts = append(prompts, text.Str)
				} else {
					review.UncheckedMedia = true
				}
			case "image_url":
				addStructuredModerationImage(review, part.Get("image_url.url"))
			default:
				review.UncheckedMedia = true
			}
		}
		review.Prompt = strings.Join(prompts, "\n")
	case provider == "vidu" && strings.Contains(target.Path, "/ent/v2/") && strings.HasSuffix(target.Path, "2video"):
		review.NegativePrompt = root.Get("negative_prompt").Str
		addStructuredModerationImages(review, root.Get("images"))
		subjects := root.Get("subjects")
		if subjects.Exists() && subjects.Type != ojson.Null && !subjects.IsArray() {
			review.UncheckedMedia = true
		}
		if subjects.IsArray() {
			for _, subject := range subjects.Array() {
				images := subject.Get("images")
				if !images.IsArray() || len(images.Array()) == 0 {
					review.UncheckedMedia = true
					continue
				}
				addStructuredModerationImages(review, images)
			}
		}
	case provider == "xai" && strings.HasSuffix(target.Path, "/v1/videos/generations"):
		for _, name := range [...]string{"image", "last_frame"} {
			if image := root.Get(name); image.Exists() && image.Type != ojson.Null {
				addStructuredModerationImage(review, image.Get("url"))
			}
		}
		for _, image := range root.Get("reference_images").Array() {
			addStructuredModerationImage(review, image.Get("url"))
		}
		for _, frame := range root.Get("keyframes").Array() {
			addStructuredModerationImage(review, frame.Get("image.url"))
		}
		review.UncheckedMedia = review.UncheckedMedia || len(root.Get("reference_audios").Array()) != 0
	case provider == "xai" && (strings.HasSuffix(target.Path, "/v1/videos/edits") || strings.HasSuffix(target.Path, "/v1/videos/extensions")):
		review.UncheckedMedia = true
	case provider == "sunoapi" && strings.HasSuffix(target.Path, "/suno/submit/LYRICS"):
	case provider == "sunoapi" && strings.HasSuffix(target.Path, "/suno/submit/MUSIC"):
		var prompts []string
		for _, field := range [...]string{"prompt", "gpt_description_prompt", "title", "tags"} {
			if text := root.Get(field).Str; strings.TrimSpace(text) != "" {
				prompts = append(prompts, text)
			}
		}
		review.Prompt = strings.Join(prompts, "\n")
		review.UncheckedMedia = strings.TrimSpace(root.Get("continue_clip_id").Str) != ""
	default:
		return nil
	}
	return review
}

func addStructuredModerationImages(review *requestplugin.ConvertedTaskModerationInput, images ojson.Result) {
	if images.IsArray() {
		for _, image := range images.Array() {
			addStructuredModerationImage(review, image)
		}
	} else if images.Exists() && images.Type != ojson.Null {
		review.UncheckedMedia = true
	}
}

func addStructuredModerationImage(review *requestplugin.ConvertedTaskModerationInput, value ojson.Result) {
	if value.Type == ojson.String {
		image := strings.TrimSpace(value.Str)
		if scheme, address, found := strings.Cut(image, "://"); found && address != "" && (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")) {
			review.Images = append(review.Images, strings.ToLower(scheme)+"://"+address)
			return
		}
		if header, payload, found := strings.Cut(image, ","); found && strings.HasPrefix(header, "data:image/") && strings.HasSuffix(header, ";base64") && payload != "" {
			review.Images = append(review.Images, image)
			return
		}
	}
	review.UncheckedMedia = true
}
