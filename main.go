package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"vk-event-notifier/config"
	"vk-event-notifier/eventlog"
	"vk-event-notifier/vk"
)

func main() {
	log.Println("🚀 Запуск монитора событий Windows Event Log...")

	cfg := config.LoadConfig()

	if cfg.VKToken == "" {
		log.Fatal("❌ VK_GROUP_TOKEN не задан")
	}
	if cfg.VKPeerID == 0 {
		log.Fatal("❌ VK_PEER_ID не задан")
	}

	notifier := vk.NewNotifier(cfg)

	monitorCfg := &eventlog.MonitorConfig{
		LogName:            cfg.EventLogName,
		ExcludeEventIDs:    cfg.ExcludeEventIDs,
		ExcludeUsers:       cfg.ExcludeUsers,
		ExcludeSources:     cfg.ExcludeSources,
		MinEventLevel:      cfg.MinEventLevel,
		SendCriticalOnly:   cfg.SendCriticalOnly,
		MaxEventsPerCheck:  cfg.MaxEventsPerCheck,
		GroupSimilarEvents: cfg.GroupSimilarEvents,
		GroupInterval:      cfg.GroupInterval,
	}

	// Добавляем отслеживаемые EventID (белый список, если нужен)
	// monitorCfg.EventIDs = map[uint32]bool{4625: true, 4778: true}

	monitor := eventlog.NewEventLogMonitor(monitorCfg)

	if err := monitor.Open(); err != nil {
		log.Fatalf("❌ Ошибка открытия журнала: %v", err)
	}
	defer monitor.Close()

	notifier.Send("✅ Мониторинг событий Windows запущен")

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(time.Duration(cfg.CheckInterval) * time.Second)
	defer ticker.Stop()

	log.Printf("📡 Ожидание событий (исключено пользователей: %d, событий: %d)...",
		len(cfg.ExcludeUsers), len(cfg.ExcludeEventIDs))

	for {
		select {
		case <-ticker.C:
			events, err := monitor.ReadEvents()
			if err != nil {
				log.Printf("⚠️ Ошибка чтения: %v", err)
				continue
			}

			for _, event := range events {
				eventType, ok := eventlog.TrackedEventIDs[event.EventID]
				if !ok {
					eventType = fmt.Sprintf("📋 Событие #%d", event.EventID)
				}

				isCritical := eventlog.CriticalEventIDs[event.EventID]
				prefix := ""
				if isCritical {
					prefix = "🚨 *КРИТИЧЕСКОЕ* "
				}

				// === УЛУЧШЕННОЕ ФОРМАТИРОВАНИЕ ===
				userInfo := ""
				if event.UserName != "" && event.UserName != "SYSTEM" && !isSystemSID(event.UserSID) {
					userInfo = fmt.Sprintf("👤 Пользователь: %s\n", event.UserName)
				} else if event.UserSID != "" {
					userInfo = fmt.Sprintf("👤 Пользователь: %s (SYSTEM)\n", formatSID(event.UserSID))
				}

				message := fmt.Sprintf(
					"%s%s\n\n📅 Время: %s\n🖥️ Компьютер: %s\n📋 Источник: %s\n%s\n📝 Описание: %s",
					prefix,
					eventType,
					event.TimeCreated.Format("02.01.2006 15:04:05"),
					event.Computer,
					event.Source,
					userInfo,
					truncate(event.Message, 800),
				)

				if err := notifier.Send(message); err != nil {
					log.Printf("❌ Ошибка отправки: %v", err)
				} else {
					log.Printf("📤 Отправлено: %s", eventType)
				}
			}

		case <-sigChan:
			log.Println("🛑 Завершение работы...")
			notifier.Send("🛑 Мониторинг остановлен")
			return
		}
	}
}

// isSystemSID проверяет, является ли SID системным
func isSystemSID(sid string) bool {
	return sid == "S-1-5-18" || sid == "S-1-5-19" || sid == "S-1-5-20"
}

// formatSID возвращает понятное имя для системных SID
func formatSID(sid string) string {
	switch sid {
	case "S-1-5-18":
		return "SYSTEM"
	case "S-1-5-19":
		return "LOCAL SERVICE"
	case "S-1-5-20":
		return "NETWORK SERVICE"
	default:
		return sid
	}
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
