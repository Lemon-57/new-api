package common

import (
	"errors"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/go-redis/redis/v8"
)

type moderationRedisConnection struct {
	client *redis.Client
}

var moderationRedis atomic.Pointer[moderationRedisConnection]
var errModerationRedisConfiguration = errors.New("invalid moderation Redis connection string")

func InitModerationRedisClient(connectionString string) error {
	connectionString = strings.TrimSpace(connectionString)
	var connection *moderationRedisConnection
	var configurationError error
	if connectionString != "" {
		connection = &moderationRedisConnection{}
		endpoint, err := url.Parse(connectionString)
		if err != nil || (endpoint.Scheme != "unix" && endpoint.Hostname() == "") {
			configurationError = errModerationRedisConfiguration
		} else {
			options, err := redis.ParseURL(connectionString)
			if err != nil {
				configurationError = errModerationRedisConfiguration
			} else {
				if options.PoolSize == 0 {
					options.PoolSize = 10
				}
				connection.client = redis.NewClient(options)
			}
		}
	}
	if previous := moderationRedis.Swap(connection); previous != nil && previous.client != nil {
		_ = previous.client.Close()
	}
	return configurationError
}

func ModerationRedisClient() *redis.Client {
	if dedicated := moderationRedis.Load(); dedicated != nil {
		return dedicated.client
	}
	if RedisEnabled {
		return RDB
	}
	return nil
}

func CloseModerationRedisClient() {
	current := moderationRedis.Load()
	if current != nil && current.client != nil && moderationRedis.CompareAndSwap(current, &moderationRedisConnection{}) {
		_ = current.client.Close()
	}
}
