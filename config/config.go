package config

import (
	"github.com/joho/godotenv"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	// ВКонтакте
	VKToken       string
	VKGroupID     int64
	VKPeerID      int64
	CheckInterval int

	// Event Log
	EventLogName string

	// Фильтрация
	ExcludeEventIDs    map[uint32]bool
	ExcludeUsers       map[string]bool
	ExcludeSources     map[string]bool
	SendCriticalOnly   bool
	MinEventLevel      uint16
	MaxEventsPerCheck  int
	GroupSimilarEvents bool
	GroupInterval      int // в секундах
}

func LoadConfig() *Config {
	godotenv.Load()

	groupID, _ := strconv.ParseInt(getEnv("VK_GROUP_ID", "0"), 10, 64)
	peerID, _ := strconv.ParseInt(getEnv("VK_PEER_ID", "0"), 10, 64)
	interval, _ := strconv.Atoi(getEnv("CHECK_INTERVAL", "30"))
	minLevel, _ := strconv.Atoi(getEnv("MIN_EVENT_LEVEL", "1"))
	maxEvents, _ := strconv.Atoi(getEnv("MAX_EVENTS_PER_CHECK", "10"))
	groupInterval, _ := strconv.Atoi(getEnv("GROUP_INTERVAL", "300"))
	sendCritical, _ := strconv.ParseBool(getEnv("SEND_CRITICAL_ONLY", "false"))
	groupEvents, _ := strconv.ParseBool(getEnv("GROUP_SIMILAR_EVENTS", "true"))

	return &Config{
		VKToken:            getEnv("VK_GROUP_TOKEN", ""),
		VKGroupID:          groupID,
		VKPeerID:           peerID,
		CheckInterval:      interval,
		EventLogName:       getEnv("EVENT_LOG_NAME", "Security"),
		ExcludeEventIDs:    parseUintSet(getEnv("EXCLUDE_EVENT_IDS", "")),
		ExcludeUsers:       parseStringSet(getEnv("EXCLUDE_USERS", "")),
		ExcludeSources:     parseStringSet(getEnv("EXCLUDE_SOURCES", "")),
		SendCriticalOnly:   sendCritical,
		MinEventLevel:      uint16(minLevel),
		MaxEventsPerCheck:  maxEvents,
		GroupSimilarEvents: groupEvents,
		GroupInterval:      groupInterval,
	}
}

func getEnv(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

// parseUintSet парсит строку "4672,4688,4689" в map[uint32]bool
func parseUintSet(s string) map[uint32]bool {
	result := make(map[uint32]bool)
	if s == "" {
		return result
	}
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if id, err := strconv.ParseUint(item, 10, 32); err == nil {
			result[uint32(id)] = true
		}
	}
	return result
}

// parseStringSet парсит строку "SYSTEM,S-1-5-18" в map[string]bool
func parseStringSet(s string) map[string]bool {
	result := make(map[string]bool)
	if s == "" {
		return result
	}
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			result[item] = true
		}
	}
	return result
}
