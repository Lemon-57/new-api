package model

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/QuantumNous/new-api/common"
)

type ChannelPoolIdentity struct {
	ExplicitPoolID string
	Fingerprint    string
	IsMultiKey     bool
}

func (id ChannelPoolIdentity) PrimaryKey() string {
	if id.ExplicitPoolID != "" {
		return "pool:" + id.ExplicitPoolID
	}
	return id.Fingerprint
}

func ResolveChannelPoolIdentity(ch *Channel) ChannelPoolIdentity {
	if ch == nil {
		return ChannelPoolIdentity{}
	}
	setting := ch.GetSetting()
	identity := ChannelPoolIdentity{
		ExplicitPoolID: strings.TrimSpace(setting.PoolID),
		IsMultiKey:     ch.ChannelInfo.IsMultiKey,
	}
	if !ch.ChannelInfo.IsMultiKey {
		baseURL := normalizePoolBaseURL(ch.GetBaseURL())
		key := strings.TrimSpace(ch.Key)
		identity.Fingerprint = fmt.Sprintf(
			"fp:%d:%s:%s",
			ch.Type,
			baseURL,
			common.GenerateHMAC("channel-pool-key/v1\x00"+key),
		)
	}
	return identity
}

func normalizePoolBaseURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return strings.TrimRight(strings.ToLower(trimmed), "/")
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func SamePoolChannelIDs(tried *Channel) (excluded map[int]struct{}, conflictWarning string) {
	excluded = make(map[int]struct{})
	if tried == nil {
		return excluded, ""
	}
	if tried.Id > 0 {
		excluded[tried.Id] = struct{}{}
	}
	triedIdentity := ResolveChannelPoolIdentity(tried)
	if triedIdentity.ExplicitPoolID == "" && triedIdentity.Fingerprint == "" {
		return excluded, ""
	}

	var candidates []*Channel
	if common.MemoryCacheEnabled {
		channelSyncLock.RLock()
		candidates = make([]*Channel, 0, len(channelsIDM))
		for _, ch := range channelsIDM {
			if ch != nil {
				candidates = append(candidates, ch)
			}
		}
		channelSyncLock.RUnlock()
	} else if DB != nil {
		_ = DB.Where("status = ?", common.ChannelStatusEnabled).Find(&candidates).Error
	}

	for _, candidate := range candidates {
		if candidate == nil || candidate.Id <= 0 || candidate.Id == tried.Id {
			continue
		}
		candidateIdentity := ResolveChannelPoolIdentity(candidate)
		explicitMatch := triedIdentity.ExplicitPoolID != "" &&
			candidateIdentity.ExplicitPoolID != "" &&
			triedIdentity.ExplicitPoolID == candidateIdentity.ExplicitPoolID
		fpMatch := triedIdentity.Fingerprint != "" &&
			candidateIdentity.Fingerprint != "" &&
			triedIdentity.Fingerprint == candidateIdentity.Fingerprint

		if explicitMatch || fpMatch {
			excluded[candidate.Id] = struct{}{}
			if conflictWarning == "" &&
				triedIdentity.ExplicitPoolID != "" &&
				candidateIdentity.ExplicitPoolID != "" &&
				explicitMatch != fpMatch {
				conflictWarning = fmt.Sprintf(
					"pool_id mismatch with upstream fingerprint between channel #%d (pool=%q) and channel #%d (pool=%q); treating as same pool",
					tried.Id, triedIdentity.ExplicitPoolID, candidate.Id, candidateIdentity.ExplicitPoolID,
				)
			}
		}
	}
	return excluded, conflictWarning
}
