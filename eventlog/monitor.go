package eventlog

import (
	"fmt"
	"log"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ============================================================================
// КОНСТАНТЫ Windows Event Log API
// ============================================================================

const (
	EVENTLOG_SEQUENTIAL_READ = 0x0001
	EVENTLOG_FORWARDS_READ   = 0x0004
	EVENTLOG_SEEK_READ       = 0x0002
	EVENTLOG_BACKWARDS_READ  = 0x0008

	EVENTLOG_SUCCESS          = 0x0000
	EVENTLOG_ERROR_TYPE       = 0x0001
	EVENTLOG_WARNING_TYPE     = 0x0002
	EVENTLOG_INFORMATION_TYPE = 0x0004
	EVENTLOG_AUDIT_SUCCESS    = 0x0008
	EVENTLOG_AUDIT_FAILURE    = 0x0010
)

type eventLogRecord struct {
	Length              uint32 // 0-3
	Reserved            uint32 // 4-7
	RecordNumber        uint32 // 8-11
	TimeGenerated       uint32 // 12-15
	TimeWritten         uint32 // 16-19
	EventID             uint32 // 20-23  ← EventID здесь
	EventType           uint16 // 24-25
	NumStrings          uint16 // 26-27
	EventCategory       uint16 // 28-29
	ReservedFlags       uint16 // 30-31
	ClosingRecordNumber uint32 // 32-35
	StringOffset        uint32 // 36-39  ← Строки здесь
	UserSidLength       uint32 // 40-43
	UserSidOffset       uint32 // 44-47
	DataLength          uint32 // 48-51
	DataOffset          uint32 // 52-55
}

// ============================================================================
// КАРТЫ СОБЫТИЙ
// ============================================================================

var TrackedEventIDs = map[uint32]string{
	3976: "🔐 Запуск приложения с правами администратора (UAC)",
	4624: "✅ Успешный вход в систему",
	4625: "❌ Неудачная попытка входа",
	4672: "👑 Вход с правами администратора",
	4634: "🚪 Выход из системы",
	4647: "🚪 Выход пользователя инициирован",
	4778: "📡 Подключение к сеансу (RDP)",
	4779: "📡 Отключение от сеанса (RDP)",
	4724: "🔑 Попытка сброса пароля",
	4740: "🔒 Учётная запись заблокирована",
	4767: "🔓 Учётная запись разблокирована",
	4720: "👤 Создана учётная запись",
	4726: "🗑️ Удалена учётная запись",
	4738: "✏️ Изменена учётная запись",
	4688: "🖥️ Запущен новый процесс",
	4104: "📜 Выполнен скрипт PowerShell",
	7045: "⚙️ Установлена новая служба",
	7040: "⚙️ Изменён тип запуска службы",
	7036: "🔧 Состояние службы изменено",
	1102: "⚠️ Журнал событий очищен",
	1074: "🔄 Инициировано завершение работы",
	6005: "🚀 Система запущена",
	6006: "🛑 Система корректно завершена",
	6008: "⚠️ Непредвиденное завершение работы",
	41:   "⚠️ Внезапное отключение питания",
	1000: "💥 Сбой приложения",
	1001: "💥 Ошибка приложения",
}

var CriticalEventIDs = map[uint32]bool{
	4625: true, 4672: true, 4778: true,
	4720: true, 4726: true, 1102: true,
	6008: true, 41: true, 1000: true, 4104: true, 3976: true, 4688: true,
}

var SystemSIDs = map[string]string{
	"S-1-5-18": "SYSTEM",
	"S-1-5-19": "LOCAL SERVICE",
	"S-1-5-20": "NETWORK SERVICE",
	"S-1-5-17": "IUSR",
}

// ============================================================================
// ТИПЫ ДАННЫХ
// ============================================================================

type WindowsEvent struct {
	EventID       uint32
	Source        string
	EventType     uint16
	EventCategory uint16
	Message       string
	Computer      string
	TimeCreated   time.Time
	UserName      string
	UserSID       string
	RecordNumber  uint32
	Strings       []string
}

type MonitorConfig struct {
	LogName             string
	IncludeEventIDs     map[uint32]bool
	ExcludeEventIDs     map[uint32]bool
	ExcludeUsers        map[string]bool
	ExcludeSources      map[string]bool
	MinEventType        uint16
	SendCriticalOnly    bool
	MaxEventsPerCheck   int
	GroupSimilarEvents  bool
	GroupIntervalSec    int
	IncludeSystemEvents bool
}

type EventLogMonitor struct {
	hLog       windows.Handle
	cfg        *MonitorConfig
	subscribed bool
	lastRead   uint32
	sentCache  map[string]time.Time
	startTime  uint32
	logName    string
}

// ============================================================================
// КОНСТРУКТОРЫ
// ============================================================================

func NewEventLogMonitor(cfg *MonitorConfig) *EventLogMonitor {
	if cfg == nil {
		cfg = &MonitorConfig{
			LogName:             "Security",
			MaxEventsPerCheck:   10,
			GroupSimilarEvents:  true,
			GroupIntervalSec:    300,
			IncludeSystemEvents: false,
		}
	}

	state, _ := LoadState(cfg.LogName)

	return &EventLogMonitor{
		cfg:       cfg,
		lastRead:  state.LastRead,
		sentCache: make(map[string]time.Time),
		startTime: uint32(time.Now().Unix()),
		logName:   cfg.LogName,
	}
}

// ============================================================================
// УПРАВЛЕНИЕ ПОДКЛЮЧЕНИЕМ
// ============================================================================

func (m *EventLogMonitor) Open() error {
	if m.subscribed {
		return nil
	}

	logName, err := syscall.UTF16PtrFromString(m.cfg.LogName)
	if err != nil {
		return fmt.Errorf("ошибка конвертации имени журнала: %w", err)
	}

	hLog, err := openEventLog(nil, logName)
	if err != nil {
		return fmt.Errorf("не удалось открыть журнал '%s': %w", m.cfg.LogName, err)
	}

	m.hLog = hLog
	m.subscribed = true
	log.Printf("📖 Открыт журнал событий: %s", m.cfg.LogName)
	return nil
}

func (m *EventLogMonitor) Close() {
	if m.lastRead > 0 {
		state := &State{LastRead: m.lastRead}
		if err := SaveState(m.logName, state); err != nil {
			log.Printf("⚠️ Не удалось сохранить состояние: %v", err)
		} else {
			log.Printf("💾 Состояние сохранено: lastRead=%d", m.lastRead)
		}
	}

	if !m.subscribed || m.hLog == 0 {
		return
	}
	closeEventLog(m.hLog)
	m.hLog = 0
	m.subscribed = false
	log.Println("📕 Журнал событий закрыт")
}

// ============================================================================
// ЧТЕНИЕ И ФИЛЬТРАЦИЯ СОБЫТИЙ
// ============================================================================

func (m *EventLogMonitor) getNumberOfEventLogRecords() (uint32, error) {
	var count uint32
	ret, _, err := procGetNumberOfEventLogRecords.Call(
		uintptr(m.hLog),
		uintptr(unsafe.Pointer(&count)),
	)
	if ret == 0 {
		return 0, err
	}
	return count, nil
}

func (m *EventLogMonitor) ReadEvents() ([]WindowsEvent, error) {
	var events []WindowsEvent

	if !m.subscribed || m.hLog == 0 {
		return events, nil
	}

	// ✅ Жёсткий фильтр: только события за последние 5 минут
	cutoffTime := time.Now().Local().Add(-10 * time.Second)
	minTimeUnix := uint32(cutoffTime.Unix())

	log.Printf("⏰ Фильтр времени: события после %s (unix=%d)",
		cutoffTime.Format("15:04:05"), minTimeUnix)

	// ✅ Правильная логика чтения
	var flags uint32
	var offset uint32

	if m.lastRead == 0 {
		// ПЕРВЫЙ ЗАПУСК: читаем с конца журнала (BACKWARDS)
		// чтобы получить только последние события
		flags = EVENTLOG_SEQUENTIAL_READ | EVENTLOG_BACKWARDS_READ
		offset = 0
		log.Printf("🔍 Первый запуск: читаем последние события (BACKWARDS)")
	} else {
		// ПОВТОРНЫЙ ЗАПУСК: читаем ТОЛЬКО новые события после lastRead
		flags = EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ
		offset = m.lastRead + 1
		log.Printf("🔍 Продолжаем с RecordNumber=%d", offset)
	}

	const bufSize = 64 * 1024
	buffer := make([]byte, bufSize)
	var bytesRead, minBytesNeeded uint32

	// ✅ Читаем ОДИН РАЗ (не в цикле!)
	err := readEventLog(m.hLog, flags, offset, &buffer[0], bufSize, &bytesRead, &minBytesNeeded)
	if err != nil {
		if err == syscall.Errno(259) { // ERROR_NO_MORE_ITEMS
			return events, nil
		}
		log.Printf("⚠️ Ошибка чтения: %v", err)
		return events, nil
	}

	if bytesRead == 0 {
		return events, nil
	}

	log.Printf("📦 Прочитано байт: %d", bytesRead)

	parsed := m.parseBuffer(buffer[:bytesRead])
	log.Printf("🔎 Распарсено событий: %d", len(parsed))

	newEventsCount := 0
	oldEventsCount := 0
	var maxRecordNumber uint32 = 0

	for _, event := range parsed {
		eventUnix := uint32(event.TimeCreated.Unix())
		isTooOld := eventUnix < minTimeUnix

		// Отслеживаем максимальный RecordNumber
		if event.RecordNumber > maxRecordNumber {
			maxRecordNumber = event.RecordNumber
		}

		// Логирование 4624/4634
		if event.EventID == 4624 || event.EventID == 4634 {
			log.Printf("📋 НАЙДЕНО #%d | Time=%s | User='%s' | RecordNumber=%d | Old=%v",
				event.EventID,
				event.TimeCreated.Format("15:04:05"),
				event.UserName,
				event.RecordNumber,
				isTooOld)
		}

		// ✅ Пропускаем старые события (но запоминаем RecordNumber!)
		if isTooOld {
			oldEventsCount++
			// Важно: обновляем lastRead даже для старых событий,
			// чтобы не читать их снова
			if event.RecordNumber > m.lastRead {
				m.lastRead = event.RecordNumber
			}
			continue
		}

		// Фильтрация
		if m.shouldProcessEvent(event) {
			if m.cfg.GroupSimilarEvents && m.isDuplicate(event) {
				continue
			}

			events = append(events, event)
			newEventsCount++

			if event.RecordNumber > m.lastRead {
				m.lastRead = event.RecordNumber
			}

			if m.cfg.GroupSimilarEvents {
				m.sentCache[m.getEventHash(event)] = time.Now()
			}
		}

		if len(events) >= m.cfg.MaxEventsPerCheck {
			break
		}
	}

	// ✅ Сохраняем позицию даже если не было новых событий
	if maxRecordNumber > m.lastRead {
		m.lastRead = maxRecordNumber
		log.Printf("💾 Обновлено lastRead=%d", m.lastRead)
	}

	log.Printf("📊 Новые: %d, Старые (отфильтрованы): %d, lastRead=%d",
		newEventsCount, oldEventsCount, m.lastRead)

	m.cleanupSentCache()
	return events, nil
}

func (m *EventLogMonitor) shouldProcessEvent(e WindowsEvent) bool {
	if len(m.cfg.IncludeEventIDs) > 0 && !m.cfg.IncludeEventIDs[e.EventID] {
		return false
	}

	if m.cfg.ExcludeEventIDs[e.EventID] {
		return false
	}

	if m.isExcludedUser(e.UserName) || m.isExcludedUser(e.UserSID) {
		return false
	}

	if !m.cfg.IncludeSystemEvents && m.isSystemAccount(e.UserName, e.UserSID) {
		return false
	}

	if m.cfg.ExcludeSources[e.Source] {
		return false
	}

	if m.cfg.MinEventType > 0 && e.EventType < m.cfg.MinEventType {
		return false
	}

	if m.cfg.SendCriticalOnly && !CriticalEventIDs[e.EventID] {
		return false
	}

	return true
}

func (m *EventLogMonitor) isExcludedUser(identifier string) bool {
	if identifier == "" {
		return false
	}

	parts := strings.Split(identifier, "\\")
	username := strings.TrimSpace(parts[len(parts)-1])

	upperName := strings.ToUpper(username)
	upperID := strings.ToUpper(identifier)

	return m.cfg.ExcludeUsers[identifier] ||
		m.cfg.ExcludeUsers[username] ||
		m.cfg.ExcludeUsers[upperName] ||
		m.cfg.ExcludeUsers[upperID]
}

func (m *EventLogMonitor) isSystemAccount(username, sid string) bool {
	// Проверка по имени (точное совпадение)
	upperUser := strings.ToUpper(strings.TrimSpace(username))
	if upperUser == "SYSTEM" || upperUser == "LOCAL SERVICE" ||
		upperUser == "NETWORK SERVICE" || upperUser == "IUSR" {
		return true
	}

	// Проверка по SID (точное совпадение, не префикс!)
	switch sid {
	case "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-17":
		return true
	}

	return false
}

func (m *EventLogMonitor) getEventHash(e WindowsEvent) string {
	msg := e.Message
	if len(msg) > 100 {
		msg = msg[:100]
	}
	return fmt.Sprintf("%d|%s|%s|%s", e.EventID, e.UserName, e.Source, msg)
}

func (m *EventLogMonitor) isDuplicate(e WindowsEvent) bool {
	hash := m.getEventHash(e)
	if lastSent, exists := m.sentCache[hash]; exists {
		if time.Since(lastSent).Seconds() < float64(m.cfg.GroupIntervalSec) {
			return true
		}
	}
	return false
}

func (m *EventLogMonitor) cleanupSentCache() {
	now := time.Now()
	maxAge := time.Duration(m.cfg.GroupIntervalSec*2) * time.Second

	for hash, t := range m.sentCache {
		if now.Sub(t) > maxAge {
			delete(m.sentCache, hash)
		}
	}
}

// ============================================================================
// ПАРСИНГ ЗАПИСЕЙ СОБЫТИЙ
// ============================================================================

func (m *EventLogMonitor) parseBuffer(buf []byte) []WindowsEvent {
	var events []WindowsEvent
	offset := 0

	for offset < len(buf) {
		if offset+48 > len(buf) {
			break
		}

		recordLen := *(*uint32)(unsafe.Pointer(&buf[offset]))
		if recordLen == 0 || recordLen > uint32(len(buf)-offset) {
			break
		}

		if event := m.parseRecord(buf[offset : offset+int(recordLen)]); event != nil {
			events = append(events, *event)
		}

		offset += int(recordLen)
	}

	return events
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func (m *EventLogMonitor) parseRecord(buf []byte) *WindowsEvent {
	if len(buf) < 56 { // ← ИСПРАВЛЕНО: было 48
		return nil
	}

	rec := (*eventLogRecord)(unsafe.Pointer(&buf[0]))

	// ✅ EventID — младшие 16 бит
	eventID := rec.EventID & 0xFFFF

	event := &WindowsEvent{
		EventID:       eventID,
		EventType:     rec.EventType,
		EventCategory: rec.EventCategory,
		RecordNumber:  rec.RecordNumber,
		TimeCreated:   time.Unix(int64(rec.TimeGenerated), 0).Local(),
		Computer:      "localhost",
		Strings:       []string{},
	}

	// ✅ Отладка для ВСЕХ событий
	log.Printf("🔍 parseRecord: EventID=%d (raw=%d), Time=%s, RecordNumber=%d, NumStrings=%d",
		eventID, rec.EventID, event.TimeCreated.Format("15:04:05"),
		rec.RecordNumber, rec.NumStrings)

	strings0 := m.extractStrings(buf, rec)
	event.Strings = strings0

	if len(strings0) > 0 {
		event.Source = strings0[0]
	}

	// ✅ Для 4688 извлекаем имя процесса
	if event.EventID == 4688 && len(strings0) >= 5 {
		// Строки 4688: [Source, Subject, ProcessName, CommandLine, ...]
		processName := strings0[2]
		cmdLine := ""
		if len(strings0) >= 4 {
			cmdLine = strings0[3]
		}

		// Формируем понятное сообщение
		event.Message = fmt.Sprintf("Запущен процесс: %s", processName)
		if cmdLine != "" && cmdLine != processName {
			event.Message += fmt.Sprintf("\nКомандная строка: %s", truncate(cmdLine, 200))
		}
	} else if len(strings0) > 1 {
		event.Message = strings0[1]
	}

	if len(strings0) > 1 {
		event.Message = strings0[1]
	}

	if event.Message == "" {
		if desc, ok := TrackedEventIDs[event.EventID]; ok {
			event.Message = desc
		} else {
			event.Message = fmt.Sprintf("Событие #%d", event.EventID)
		}
	}

	event.UserName, event.UserSID = m.extractUser(buf, rec, strings0)

	if len(event.Message) > 1000 {
		event.Message = event.Message[:1000] + "..."
	}

	return event
}

func (m *EventLogMonitor) extractStrings(buf []byte, rec *eventLogRecord) []string {
	var result []string

	if rec.NumStrings == 0 || rec.StringOffset == 0 {
		return result
	}

	base := int(rec.StringOffset)

	for i := uint16(0); i < rec.NumStrings; i++ {
		if base >= len(buf) {
			break
		}

		end := base
		for end+1 < len(buf) && !(buf[end] == 0 && buf[end+1] == 0) {
			end += 2
		}

		if end > base {
			s := utf16LEBytesToString(buf[base:end])
			if s != "" {
				result = append(result, s)
			}
		}
		base = end + 2
	}

	return result
}

func (m *EventLogMonitor) extractUser(buf []byte, rec *eventLogRecord, str []string) (string, string) {
	var username, sid string

	// Ищем SID и имя пользователя в строках
	for _, s := range str {
		// SID имеет формат S-1-5-...
		if strings.HasPrefix(s, "S-1-5-") && len(s) > 10 {
			if sid == "" {
				sid = s
			}
			continue
		}

		// Имя пользователя: не пустое, не слишком длинное
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || len(trimmed) > 50 {
			continue
		}

		// Пропускаем очевидные не-имена
		upper := strings.ToUpper(trimmed)
		if strings.Contains(upper, "MICROSOFT") ||
			strings.Contains(upper, "WINDOWS") ||
			strings.Contains(upper, "AUDITING") ||
			strings.Contains(upper, "INFORMATION") {
			continue
		}

		// Пропускаем технические строки
		if strings.Contains(trimmed, "{") || strings.Contains(trimmed, "}") ||
			strings.Contains(trimmed, "0x") || strings.Contains(trimmed, "%%") {
			continue
		}

		// Берём первое подходящее как имя пользователя
		// Но НЕ если это SID или системное имя
		if username == "" && !strings.HasPrefix(trimmed, "S-1-5-") {
			// Дополнительная проверка: имя не должно быть слишком общим
			if upper != "SECURITY" && upper != "AUDIT" &&
				upper != "SUCCESS" && upper != "FAILURE" {
				username = trimmed
			}
		}
	}

	// Если нашли SID, но не имя — попробуем преобразовать
	if sid != "" && username == "" {
		if name, ok := SystemSIDs[sid]; ok {
			username = name
		}
	}

	return username, sid
}

func utf16LEBytesToString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = uint16(b[i*2]) | (uint16(b[i*2+1]) << 8)
	}
	return windows.UTF16ToString(u16)
}

// ============================================================================
// WINDOWS API ОБЁРТКИ (advapi32.dll)
// ============================================================================

var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	procOpenEventLogW              = advapi32.NewProc("OpenEventLogW")
	procReadEventLogW              = advapi32.NewProc("ReadEventLogW")
	procCloseEventLog              = advapi32.NewProc("CloseEventLog")
	procGetNumberOfEventLogRecords = advapi32.NewProc("GetNumberOfEventLogRecords")
)

func openEventLog(serverName, logName *uint16) (windows.Handle, error) {
	ret, _, err := procOpenEventLogW.Call(
		uintptr(unsafe.Pointer(serverName)),
		uintptr(unsafe.Pointer(logName)),
	)
	if ret == 0 {
		return 0, err
	}
	return windows.Handle(ret), nil
}

func readEventLog(hLog windows.Handle, flags, offset uint32, buf *byte, bytes uint32, bytesRead, minBytesNeeded *uint32) error {
	ret, _, _ := procReadEventLogW.Call(
		uintptr(hLog),
		uintptr(flags),
		uintptr(offset),
		uintptr(unsafe.Pointer(buf)),
		uintptr(bytes),
		uintptr(unsafe.Pointer(bytesRead)),
		uintptr(unsafe.Pointer(minBytesNeeded)),
	)
	if ret == 0 {
		return syscall.GetLastError()
	}
	return nil
}

func closeEventLog(hLog windows.Handle) error {
	ret, _, err := procCloseEventLog.Call(uintptr(hLog))
	if ret == 0 {
		return err
	}
	return nil
}

// ============================================================================
// ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
// ============================================================================

func FormatUserName(username, sid string) string {
	if username != "" && username != "SYSTEM" {
		return username
	}

	if name, ok := SystemSIDs[sid]; ok {
		return name
	}

	if sid != "" {
		return sid
	}

	return "Неизвестный пользователь"
}

func GetEventDescription(event WindowsEvent) string {
	desc, ok := TrackedEventIDs[event.EventID]
	if !ok {
		desc = fmt.Sprintf("Событие #%d", event.EventID)
	}

	if event.UserName == "SYSTEM" || event.UserSID == "S-1-5-18" {
		desc += " (системное событие)"
	}

	switch event.EventType {
	case EVENTLOG_ERROR_TYPE:
		desc = "❌ " + desc
	case EVENTLOG_WARNING_TYPE:
		desc = "⚠️ " + desc
	case EVENTLOG_AUDIT_SUCCESS:
		desc = "✅ " + desc
	case EVENTLOG_AUDIT_FAILURE:
		desc = "❌ " + desc
	}

	return desc
}
