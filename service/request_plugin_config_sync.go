package service

import (
	"context"
	"strconv"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/go-redis/redis/v8"
)

func StartRequestPluginConfigSync(ctx context.Context) {
	client := common.ModerationRedisClient()
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		syncRequestPluginConfig(ctx, client, ticker.C)
	}()
}

func syncRequestPluginConfig(ctx context.Context, client *redis.Client, refresh <-chan time.Time) {
	var messages <-chan *redis.Message
	if client != nil {
		updates := client.Subscribe(ctx, model.RequestPluginConfigInvalidationChannel)
		defer updates.Close()
		messages = updates.Channel()
	}
	reload := func(version int64) {
		bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_ = model.RefreshRequestPluginConfig(bounded, version)
	}
	reload(0)
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-refresh:
			if ok {
				reload(0)
			} else {
				refresh = nil
			}
		case message, ok := <-messages:
			if !ok {
				messages = nil
				continue
			}
			version, err := strconv.ParseInt(message.Payload, 10, 64)
			if err == nil && version > 0 && version <= 1<<53-1 {
				reload(version)
			}
		}
	}
}
