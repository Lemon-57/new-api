package requestplugin

import (
	"bytes"
	"context"
	"slices"
	"strings"

	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
)

type moderationObservationMedia struct {
	attachments []jsplugin.Attachment
	items       []mediaItem
	bytes       int
	document    bool
}

func selectModerationObservationMedia(source *callMedia, input *jsplugin.ModerationObservationInput, limit int) (moderationObservationMedia, bool) {
	var plan moderationObservationMedia
	refs := make(map[string]string)
	for _, attachment := range source.Attachments() {
		if !input.SelectsAttachment(attachment.Path) {
			continue
		}
		if attachment.Ref != "" {
			ref, found := refs[attachment.Ref]
			if !found {
				if item, available := source.item(attachment.Ref); available {
					ref = mediaRef(len(plan.items))
					plan.items = append(plan.items, item)
					plan.bytes += len(item.mime) + len(item.filename) + len(item.raw)
					if item.inline != nil {
						plan.bytes += len(item.inline.data)
					}
				}
				refs[attachment.Ref] = ref
			}
			attachment.Ref = ref
		}
		plan.document = plan.document || (attachment.Kind == "document" && attachment.Ref != "")
		plan.bytes += 512 + len(attachment.Ref) + len(attachment.Kind) + len(attachment.Path) + len(attachment.URL) + len(attachment.Filename) + len(attachment.Mime)
		if plan.bytes > limit {
			return moderationObservationMedia{}, false
		}
		plan.attachments = append(plan.attachments, attachment)
	}
	return plan, true
}

func (plan moderationObservationMedia) Retain() *callMedia {
	retained := &callMedia{request: &requestMedia{}, moderationInput: true, listed: true,
		attachments: make([]jsplugin.Attachment, len(plan.attachments)), retained: make([]mediaItem, len(plan.items))}
	for index, attachment := range plan.attachments {
		attachment.Ref, attachment.Kind = strings.Clone(attachment.Ref), strings.Clone(attachment.Kind)
		attachment.Path, attachment.URL = strings.Clone(attachment.Path), strings.Clone(attachment.URL)
		attachment.Filename, attachment.Mime = strings.Clone(attachment.Filename), strings.Clone(attachment.Mime)
		retained.attachments[index] = attachment
	}
	for index, item := range plan.items {
		item.mime, item.filename, item.raw = strings.Clone(item.mime), strings.Clone(item.filename), bytes.Clone(item.raw)
		if item.inline != nil {
			item.inline = &inlineMedia{mime: item.mime, data: strings.Clone(item.inline.data), audio: item.inline.audio}
		}
		retained.retained[index] = item
	}
	return retained
}

func queueModerationDocumentInput(ctx context.Context, audit *service.ModerationAudit, call Call, instance *request_plugin_setting.Instance, plugin *jsplugin.LoadedPlugin, body []byte, media *callMedia) bool {
	size := len(body)
	if call.form != nil {
		size += len(call.form.raw)
	}
	if !slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationPreparedInput) {
		queueModerationIngress(audit, call, plugin, body)
		return true
	}
	input, err := jsplugin.PrepareModerationObservationInput(ctx, jsplugin.TransformRequest{Body: media.view, Form: call.form != nil},
		jsplugin.TransformContext{Format: call.Format, Path: call.Path, Model: call.Model, Config: instance.Config})
	if err != nil {
		if ctx.Err() == nil {
			audit.Record(ctx, "continue", "", "", true, nil, nil)
		}
		return true
	}
	if input == nil {
		queueModerationIngress(audit, call, plugin, body)
		return true
	}
	if !slices.ContainsFunc(media.Attachments(), func(attachment jsplugin.Attachment) bool {
		return attachment.Kind == "document" && attachment.Ref != "" && input.SelectsAttachment(attachment.Path)
	}) {
		return false
	}
	if size <= service.ModerationObservationMaxBytes {
		queueModerationIngress(audit, call, plugin, body)
		return true
	}
	attachments, fits := selectModerationObservationMedia(media, input, service.ModerationObservationMaxRetainedBytes-input.RetainedBytes())
	if !fits {
		audit.Skip("oversize")
		return true
	}
	if !attachments.document {
		return false
	}
	transform := jsplugin.TransformContext{Stage: call.Stage, Format: call.Format, Path: call.Path, Model: call.Model, UpstreamModel: call.UpstreamModel,
		Group: call.Group, Channel: call.Channel, Attempt: call.Attempt, User: call.User, Token: call.Token}
	audit.EnqueueSelectedDocumentInput(input.RetainedBytes()+attachments.bytes, func() func(context.Context, *request_plugin_setting.Instance) {
		request, err := input.Retain(ctx)
		if err != nil {
			if ctx.Err() == nil {
				audit.Record(ctx, "continue", "", "", true, nil, nil)
			}
			return nil
		}
		transform.Media = attachments.Retain()
		return func(workerCtx context.Context, current *request_plugin_setting.Instance) {
			transform.Instance = jsplugin.TransformInstance{ID: current.ID, Name: current.Name}
			transform.Config = current.Config
			transform.ModerationImageHistory = audit.CheckImageHistory
			fetch := audit.Fetcher(service.RequestPluginFetcher(plugin, current.Config))
			result, err := plugin.CallTransform(jsplugin.WithFetcher(workerCtx, fetch), transform, request)
			audit.Record(workerCtx, result.Action, result.Code, result.RuleID, err != nil, result.Notice, result.Findings)
		}
	})
	return true
}
