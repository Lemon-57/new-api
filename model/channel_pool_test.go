package model

import (
	"fmt"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/dto"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestChannelSelectionWithExclusionsDoesNotSkipPriority(t *testing.T) {
	origDB := DB
	origMem := common.MemoryCacheEnabled
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&Channel{}, &Ability{}))
	DB = db
	t.Cleanup(func() {
		DB = origDB
		common.MemoryCacheEnabled = origMem
		if sqlDB, sqlErr := db.DB(); sqlErr == nil {
			_ = sqlDB.Close()
		}
	})

	p100, p50, p10 := int64(100), int64(50), int64(10)
	w := uint(100)
	channels := []*Channel{
		{Id: 801, Type: constant.ChannelTypeGemini, Key: "k1", Status: common.ChannelStatusEnabled, Name: "c100", Weight: &w, Models: "gemini-test", Group: "default", Priority: &p100},
		{Id: 802, Type: constant.ChannelTypeGemini, Key: "k2", Status: common.ChannelStatusEnabled, Name: "c50", Weight: &w, Models: "gemini-test", Group: "default", Priority: &p50},
		{Id: 803, Type: constant.ChannelTypeGemini, Key: "k3", Status: common.ChannelStatusEnabled, Name: "c10", Weight: &w, Models: "gemini-test", Group: "default", Priority: &p10},
	}
	for _, ch := range channels {
		require.NoError(t, db.Create(ch).Error)
		require.NoError(t, db.Create(&Ability{
			Group:     "default",
			Model:     "gemini-test",
			ChannelId: ch.Id,
			Enabled:   true,
			Priority:  ch.Priority,
			Weight:    w,
		}).Error)
	}

	filters := []dto.ChannelFilter{{
		Kind:               dto.FilterExcludeChannelIDs,
		ExcludedChannelIDs: map[int]struct{}{801: {}},
	}}

	t.Run("memory cache picks priority 50 instead of skipping to 10 on retry=1", func(t *testing.T) {
		common.MemoryCacheEnabled = true
		InitChannelCache()
		selected, selErr := GetRandomSatisfiedChannel("default", "gemini-test", 1, filters)
		require.NoError(t, selErr)
		require.NotNil(t, selected)
		assert.Equal(t, 802, selected.Id)
	})

	t.Run("db fallback picks priority 50 instead of skipping to 10 on retry=1", func(t *testing.T) {
		common.MemoryCacheEnabled = false
		selected, selErr := GetRandomSatisfiedChannel("default", "gemini-test", 1, filters)
		require.NoError(t, selErr)
		require.NotNil(t, selected)
		assert.Equal(t, 802, selected.Id)
	})
}

func TestSamePoolChannelIDsExplicitAndFingerprintFallback(t *testing.T) {
	origMem := common.MemoryCacheEnabled
	common.MemoryCacheEnabled = true
	channelSyncLock.Lock()
	origChannels := channelsIDM
	base := "http://127.0.0.1:28142/"
	baseNoSlash := "http://127.0.0.1:28142"
	otherBase := "https://api.example.com"
	poolAGY := `{"pool_id":"agy-rs"}`
	poolOther := `{"pool_id":"other-pool"}`
	ch1 := &Channel{Id: 901, Type: constant.ChannelTypeGemini, Key: "sk-same", BaseURL: &base, Status: common.ChannelStatusEnabled, Setting: &poolAGY}
	ch2 := &Channel{Id: 902, Type: constant.ChannelTypeGemini, Key: "sk-different", BaseURL: &otherBase, Status: common.ChannelStatusEnabled, Setting: &poolAGY}
	ch3 := &Channel{Id: 903, Type: constant.ChannelTypeGemini, Key: "sk-same", BaseURL: &baseNoSlash, Status: common.ChannelStatusEnabled, Setting: &poolOther}
	ch4 := &Channel{Id: 904, Type: constant.ChannelTypeGemini, Key: "sk-independent", BaseURL: &otherBase, Status: common.ChannelStatusEnabled}
	channelsIDM = map[int]*Channel{901: ch1, 902: ch2, 903: ch3, 904: ch4}
	channelSyncLock.Unlock()
	t.Cleanup(func() {
		channelSyncLock.Lock()
		channelsIDM = origChannels
		channelSyncLock.Unlock()
		common.MemoryCacheEnabled = origMem
	})

	excluded, warn := SamePoolChannelIDs(ch1)
	assert.Contains(t, excluded, 901)
	assert.Contains(t, excluded, 902, "same explicit pool_id must be excluded")
	assert.Contains(t, excluded, 903, "same upstream fingerprint must conservatively be excluded")
	assert.NotContains(t, excluded, 904, "independent pool must remain eligible")
	assert.NotEmpty(t, warn, "explicit/fingerprint conflict must emit warning")
}
