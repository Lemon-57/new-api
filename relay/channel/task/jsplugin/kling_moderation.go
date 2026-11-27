package jsplugin

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/QuantumNous/new-api/relay/requestplugin"
)

func klingModerationInput(body []byte, endpoint string) *requestplugin.ConvertedTaskModerationInput {
	target, err := url.Parse(endpoint)
	root := ojson.GetBytesNoCopy(body, "@this")
	if err != nil || !root.IsObject() {
		return nil
	}
	review := &requestplugin.ConvertedTaskModerationInput{Prompt: root.Get("prompt").Str, NegativePrompt: root.Get("negative_prompt").Str}
	switch {
	case strings.HasSuffix(target.Path, "/v1/videos/text2video"):
	case strings.HasSuffix(target.Path, "/v1/videos/image2video"):
		addKlingModerationImage(review, root.Get("image"))
		addKlingModerationImage(review, root.Get("image_tail"))
	case path.Base(path.Dir(target.Path)) == "text-to-video":
	case path.Base(path.Dir(target.Path)) == "image-to-video", path.Base(path.Dir(target.Path)) == "omni-video":
		var prompts []string
		contents := root.Get("contents")
		if contents.Exists() && !contents.IsArray() {
			review.UncheckedMedia = true
		}
		for _, part := range contents.Array() {
			switch part.Get("type").Str {
			case "prompt":
				if text := part.Get("text").Str; text != "" {
					prompts = append(prompts, text)
				}
			case "first_frame", "last_frame", "refer_image":
				addKlingModerationImage(review, part.Get("url"))
			default:
				review.UncheckedMedia = true
			}
		}
		review.Prompt = strings.Join(prompts, "\n")
	default:
		return nil
	}
	for _, key := range [...]string{"element_list", "voice_list", "image_list"} {
		if value := root.Get(key); value.Exists() && value.Type != ojson.Null && (!value.IsArray() || len(value.Array()) != 0) {
			review.UncheckedMedia = true
		}
	}
	return review
}

func addKlingModerationImage(review *requestplugin.ConvertedTaskModerationInput, value ojson.Result) {
	if !value.Exists() || value.Type == ojson.Null {
		return
	}
	image := strings.TrimSpace(value.Str)
	if value.Type == ojson.String && image == "" {
		return
	}
	if strings.HasPrefix(image, "https://") || strings.HasPrefix(image, "http://") {
		review.Images = append(review.Images, image)
		return
	}
	if header, data, found := strings.Cut(image, ","); found && strings.HasPrefix(header, "data:image/") && strings.HasSuffix(header, ";base64") && data != "" {
		review.Images = append(review.Images, image)
		return
	}
	if value.Type != ojson.String || image == "" || strings.ContainsRune(image, ':') || len(image)%4 != 0 {
		review.UncheckedMedia = true
		return
	}
	var header [513]byte
	count, err := base64.StdEncoding.Decode(header[:], []byte(image[:min(len(image), base64.StdEncoding.EncodedLen(len(header)))]))
	if err == nil {
		if mime := http.DetectContentType(header[:count]); strings.HasPrefix(mime, "image/") {
			review.Images = append(review.Images, "data:"+mime+";base64,"+image)
			return
		}
	}
	review.UncheckedMedia = true
}
