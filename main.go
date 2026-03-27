package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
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
		LogName:             cfg.EventLogName,
		ExcludeEventIDs:     cfg.ExcludeEventIDs,
		IncludeEventIDs:     cfg.IncludeEventIDs,
		ExcludeUsers:        cfg.ExcludeUsers,
		ExcludeSources:      cfg.ExcludeSources,
		IncludeSystemEvents: cfg.IncludeSystemEvents,
		SendCriticalOnly:    cfg.SendCriticalOnly,
		MinEventType:        cfg.MinEventType,
		MaxEventsPerCheck:   cfg.MaxEventsPerCheck,
		GroupSimilarEvents:  cfg.GroupSimilarEvents,
		GroupIntervalSec:    cfg.GroupIntervalSec,
	}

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

	log.Printf("📡 Ожидание событий (исключено пользователей: %d)", len(cfg.ExcludeUsers))

	for {
		select {
		case <-ticker.C:
			events, err := monitor.ReadEvents()
			if err != nil {
				log.Printf("⚠️ Ошибка чтения: %v", err)
				continue
			}

			for _, event := range events {
				eventType := eventlog.GetEventDescription(event)

				isCritical := eventlog.CriticalEventIDs[event.EventID]
				prefix := ""
				if isCritical {
					prefix = "🚨 *КРИТИЧЕСКОЕ* "
				}

				user := eventlog.FormatUserName(event.UserName, event.UserSID)
				userLine := ""
				if user != "" && !strings.Contains(user, "S-1-5-") {
					userLine = fmt.Sprintf("👤 Пользователь: %s\n", user)
				}

				message := fmt.Sprintf(
					"%s%s\n\n📅 Время: %s\n🖥️ Компьютер: %s\n📋 Источник: %s\n%s📝 Описание: %s",
					prefix, eventType,
					event.TimeCreated.Format("02.01.2006 15:04:05"),
					event.Computer,
					event.Source,
					userLine,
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
			monitor.Close()
			notifier.Send("🛑 Мониторинг остановлен")
			return
		}
	}
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
