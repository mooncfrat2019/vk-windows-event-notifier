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

	// Валидация конфигурации
	if cfg.VKToken == "" {
		log.Fatal("❌ VK_GROUP_TOKEN не задан в .env")
	}
	if cfg.VKPeerID == 0 {
		log.Fatal("❌ VK_PEER_ID не задан в .env")
	}

	// Инициализация компонентов
	notifier := vk.NewNotifier(cfg)

	monitorCfg := &eventlog.MonitorConfig{
		LogName:             cfg.EventLogName,
		IncludeEventIDs:     cfg.IncludeEventIDs,
		ExcludeEventIDs:     cfg.ExcludeEventIDs,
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

	// Открытие журнала событий
	if err := monitor.Open(); err != nil {
		log.Fatalf("❌ Ошибка открытия журнала: %v", err)
	}
	defer monitor.Close()

	// Тестовое сообщение при запуске
	if err := notifier.Send("✅ Мониторинг событий Windows запущен"); err != nil {
		log.Printf("⚠️ Не удалось отправить тестовое сообщение: %v", err)
	}

	// Обработка сигналов завершения (Ctrl+C, SIGTERM)
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Таймер проверки событий
	ticker := time.NewTicker(time.Duration(cfg.CheckInterval) * time.Second)
	defer ticker.Stop()

	log.Printf("📡 Ожидание событий (интервал: %d сек, исключено пользователей: %d)",
		cfg.CheckInterval, len(cfg.ExcludeUsers))

	// Основной цикл
	for {
		select {
		case <-ticker.C:
			events, err := monitor.ReadEvents()
			if err != nil {
				log.Printf("⚠️ Ошибка чтения событий: %v", err)
				continue
			}

			for _, event := range events {
				// Формирование уведомления
				notification := formatNotification(event)

				if err := notifier.Send(notification); err != nil {
					log.Printf("❌ Ошибка отправки уведомления: %v", err)
				} else {
					eventType, ok := eventlog.TrackedEventIDs[event.EventID]
					if !ok {
						eventType = fmt.Sprintf("Событие #%d", event.EventID)
					}
					log.Printf("📤 Отправлено: %s", eventType)
				}
			}

		case <-sigChan:
			log.Println("🛑 Получен сигнал завершения...")
			monitor.Close() // Сохраняет lastRead перед выходом
			_ = notifier.Send("🛑 Мониторинг событий остановлен")
			return
		}
	}
}

// formatNotification формирует текст уведомления для ВКонтакте
func formatNotification(event eventlog.WindowsEvent) string {
	eventType := eventlog.GetEventDescription(event)

	isCritical := eventlog.CriticalEventIDs[event.EventID]
	prefix := ""
	if isCritical {
		prefix = "🚨 *КРИТИЧЕСКОЕ* "
	}

	// Форматирование пользователя
	user := eventlog.FormatUserName(event.UserName, event.UserSID)
	userLine := ""
	if user != "" && !strings.Contains(user, "S-1-5-") {
		userLine = fmt.Sprintf("👤 Пользователь: %s\n", user)
	}

	// Специальное форматирование для события 4688 (запуск процесса)
	processInfo := ""
	if event.EventID == 4688 && len(event.Strings) >= 3 {
		processName := extractFileName(event.Strings[2])
		processInfo = fmt.Sprintf("📦 Процесс: %s\n", processName)

		// Командная строка (если есть и не слишком длинная)
		if len(event.Strings) >= 4 && event.Strings[3] != "" {
			cmdLine := truncate(event.Strings[3], 250)
			if cmdLine != processName {
				processInfo += fmt.Sprintf("⌨️ Команда: %s\n", cmdLine)
			}
		}
	}

	// Сборка итогового сообщения
	message := fmt.Sprintf(
		"%s%s\n\n📅 Время: %s\n🖥️ Компьютер: %s\n📋 Источник: %s\n%s%s📝 Описание: %s",
		prefix,
		eventType,
		event.TimeCreated.Format("02.01.2006 15:04:05"),
		event.Computer,
		event.Source,
		userLine,
		processInfo,
		truncate(event.Message, 800),
	)

	return message
}

// extractFileName извлекает имя файла из полного пути
func extractFileName(path string) string {
	// Обработка путей с обратными слешами (Windows)
	parts := strings.Split(path, "\\")
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	// Обработка путей с прямыми слешами (на всякий случай)
	parts = strings.Split(path, "/")
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return path
}

// truncate обрезает строку до указанной длины
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
