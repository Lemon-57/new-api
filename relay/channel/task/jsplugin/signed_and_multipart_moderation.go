package jsplugin

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/QuantumNous/new-api/relay/requestplugin"
)

const taskModerationImageMaxBytes = 20 << 20

func jimengModerationInput(body []byte, endpoint string) *requestplugin.ConvertedTaskModerationInput {
	target, err := url.Parse(endpoint)
	root := ojson.GetBytesNoCopy(body, "@this")
	if err != nil || !root.IsObject() || (!strings.HasSuffix(target.Path, "/submit_task_v2") && target.Query().Get("Action") != "CVSync2AsyncSubmitTask") {
		return nil
	}
	review := &requestplugin.ConvertedTaskModerationInput{Prompt: root.Get("prompt").Str}
	binary := root.Get("binary_data_base64")
	if binary.Exists() && binary.Type != ojson.Null && !binary.IsArray() {
		review.UncheckedMedia = true
	}
	if binary.IsArray() {
		for _, image := range binary.Array() {
			if image.Type == ojson.String {
				if imageURL := jimengModerationImageURL(image.Str); imageURL != "" {
					review.Images = append(review.Images, imageURL)
					continue
				}
			}
			review.UncheckedMedia = true
		}
	}
	urls := root.Get("image_urls")
	if urls.Exists() && urls.Type != ojson.Null && !urls.IsArray() {
		review.UncheckedMedia = true
	}
	if urls.IsArray() {
		for _, image := range urls.Array() {
			addStructuredModerationImage(review, image)
		}
	}
	return review
}

func jimengModerationImageURL(encoded string) string {
	encoded = strings.TrimSpace(encoded)
	if strings.HasPrefix(encoded, "data:image/") {
		header, payload, found := strings.Cut(encoded, ",")
		if !found || !strings.HasSuffix(header, ";base64") {
			return ""
		}
		encoded = payload
	}
	if encoded == "" || len(encoded) > base64.StdEncoding.EncodedLen(taskModerationImageMaxBytes) {
		return ""
	}
	decoder := base64.NewDecoder(base64.StdEncoding, strings.NewReader(encoded))
	var header [512]byte
	count, err := io.ReadFull(decoder, header[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return ""
	}
	imageType := http.DetectContentType(header[:count])
	if !strings.HasPrefix(imageType, "image/") {
		return ""
	}
	remaining, err := io.Copy(io.Discard, decoder)
	if err != nil || int64(count)+remaining > taskModerationImageMaxBytes {
		return ""
	}
	return "data:" + imageType + ";base64," + encoded
}

func soraJSONModerationInput(body []byte, endpoint string) *requestplugin.ConvertedTaskModerationInput {
	target, err := url.Parse(endpoint)
	root := ojson.GetBytesNoCopy(body, "@this")
	if err != nil || !root.IsObject() {
		return nil
	}
	remix := strings.Contains(target.Path, "/v1/videos/") && strings.HasSuffix(target.Path, "/remix")
	if !strings.HasSuffix(target.Path, "/v1/videos") && !remix {
		return nil
	}
	review := &requestplugin.ConvertedTaskModerationInput{Prompt: root.Get("prompt").Str, NegativePrompt: root.Get("negative_prompt").Str, UncheckedMedia: remix}
	for _, field := range [...]string{"input_reference", "image"} {
		image := root.Get(field)
		if !image.Exists() || image.Type == ojson.Null || (image.Type == ojson.String && strings.TrimSpace(image.Str) == "") {
			continue
		}
		if image.IsObject() {
			image = image.Get("url")
		}
		addStructuredModerationImage(review, image)
	}
	return review
}

func soraMultipartModerationInput(body []byte, contentType string) (*requestplugin.ConvertedTaskModerationInput, error) {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, err
	}
	review := &requestplugin.ConvertedTaskModerationInput{}
	reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			return review, nil
		}
		if err != nil {
			return nil, err
		}
		field := part.FormName()
		if part.FileName() != "" {
			if field != "input_reference" {
				review.UncheckedMedia = true
				continue
			}
			data, err := io.ReadAll(io.LimitReader(part, taskModerationImageMaxBytes+1))
			if err != nil {
				return nil, err
			}
			imageType, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
			if imageType == "" || imageType == "application/octet-stream" {
				imageType = http.DetectContentType(data)
			}
			if len(data) == 0 || len(data) > taskModerationImageMaxBytes || !strings.HasPrefix(imageType, "image/") {
				review.UncheckedMedia = true
				continue
			}
			review.Images = append(review.Images, "data:"+imageType+";base64,"+base64.StdEncoding.EncodeToString(data))
			continue
		}
		switch field {
		case "prompt", "negative_prompt", "input_reference", "image":
			data, err := io.ReadAll(part)
			if err != nil {
				return nil, err
			}
			switch field {
			case "prompt":
				review.Prompt = string(data)
			case "negative_prompt":
				review.NegativePrompt = string(data)
			default:
				if strings.TrimSpace(string(data)) == "" {
					continue
				}
				addStructuredModerationImage(review, ojson.Result{Type: ojson.String, Str: string(data)})
			}
		}
	}
}
