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
	// Флаги для ReadEventLog
	EVENTLOG_SEQUENTIAL_READ = 0x0001
	EVENTLOG_FORWARDS_READ   = 0x0004
	EVENTLOG_SEEK_READ       = 0x0002
	EVENTLOG_BACKWARDS_READ  = 0x0008

	// Типы событий
	EVENTLOG_SUCCESS          = 0x0000
	EVENTLOG_ERROR_TYPE       = 0x0001
	EVENTLOG_WARNING_TYPE     = 0x0002
	EVENTLOG_INFORMATION_TYPE = 0x0004
	EVENTLOG_AUDIT_SUCCESS    = 0x0008
	EVENTLOG_AUDIT_FAILURE    = 0x0010
)

// Структура EVENTLOGRECORD (официальная, упрощённая)
type eventLogRecord struct {
	Length              uint32
	Reserved            uint32
	RecordNumber        uint32
	TimeGenerated       uint32
	TimeWritten         uint32
	EventID             uint32
	EventType           uint16
	NumStrings          uint16
	EventCategory       uint16
	ReservedFlags       uint16
	ClosingRecordNumber uint32
	StringOffset        uint32
	UserSidLength       uint32
	UserSidOffset       uint32
	DataLength          uint32
	DataOffset          uint32
}

// ============================================================================
// КАРТЫ СОБЫТИЙ
// ============================================================================

// TrackedEventIDs — отслеживаемые EventID с описанием
var TrackedEventIDs = map[uint32]string{
	// === Авторизация и вход ===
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
	4771: "❌ Неудачная пред-аутентификация Kerberos",

	// === Управление учётными записями ===
	4720: "👤 Создана учётная запись",
	4726: "🗑️ Удалена учётная запись",
	4738: "✏️ Изменена учётная запись",
	4741: "👤 Создан объект компьютера",
	4742: "✏️ Изменён объект компьютера",
	4743: "🗑️ Удалён объект компьютера",
	4732: "👥 Пользователь добавлен в группу безопасности",
	4733: "👥 Пользователь удалён из группы безопасности",

	// === Процессы и выполнение кода ===
	4688: "🖥️ Запущен новый процесс",
	4689: "🛑 Процесс завершён",
	4104: "📜 Выполнен скрипт PowerShell",
	4103: "📜 Выполнен блок PowerShell",
	4105: "📜 PowerShell: начало выполнения скрипта",

	// === Службы ===
	7045: "⚙️ Установлена новая служба",
	7040: "⚙️ Изменён тип запуска службы",
	7036: "🔧 Состояние службы изменено",
	7034: "❌ Служба неожиданно завершена",

	// === Система ===
	1102: "⚠️ Журнал событий очищен",
	1100: "⚠️ Служба журнала событий остановлена",
	1074: "🔄 Инициировано завершение работы / перезагрузка",
	6005: "🚀 Система запущена (журнал событий)",
	6006: "🛑 Система корректно завершена",
	6008: "⚠️ Непредвиденное завершение работы",
	41:   "⚠️ Внезапное отключение питания / перезагрузка",
	12:   "🚀 Система загрузилась",
	13:   "🛑 Система завершает работу",

	// === Приложения ===
	1000: "💥 Сбой приложения (Application Error)",
	1001: "💥 Ошибка приложения (Application Hang)",
	1002: "💥 Приложение не отвечает",
	219:  "⚠️ Проблема с устройством / драйвером",

	// === Сеть и брандмауэр ===
	5152: "🔥 Брандмауэр заблокировал пакет",
	5154: "🔥 Приложение прослушивает порт",
	5156: "✅ Брандмауэр разрешил соединение",
	5157: "🔥 Брандмауэр заблокировал соединение",
}

// CriticalEventIDs — события, требующие немедленного уведомления
var CriticalEventIDs = map[uint32]bool{
	4625: true, // Неудачный вход
	4672: true, // Вход с правами админа
	4778: true, // RDP подключение
	4720: true, // Создание учётной записи
	4726: true, // Удаление учётной записи
	1102: true, // Очистка журнала
	6008: true, // Непредвиденное завершение
	41:   true, // Внезапное отключение
	1000: true, // Сбой приложения
	4104: true, // PowerShell скрипт
	4732: true, // Добавление в группу безопасности
	7045: true, // Установка службы
}

// SystemSIDs — известные системные SID для понятного отображения
var SystemSIDs = map[string]string{
	"S-1-5-18":     "SYSTEM",
	"S-1-5-19":     "LOCAL SERVICE",
	"S-1-5-20":     "NETWORK SERVICE",
	"S-1-5-17":     "IUSR",
	"S-1-5-11":     "Authenticated Users",
	"S-1-5-32-544": "Administrators",
	"S-1-5-32-545": "Users",
	"S-1-5-32-546": "Guests",
}

// ============================================================================
// ТИПЫ ДАННЫХ
// ============================================================================

// WindowsEvent представляет событие из журнала Windows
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
	Strings       []string // Все строки события для гибкого парсинга
}

// MonitorConfig — конфигурация фильтрации
type MonitorConfig struct {
	LogName             string          // Имя журнала: "Security", "System", "Application"
	IncludeEventIDs     map[uint32]bool // Белый список (пустой = все)
	ExcludeEventIDs     map[uint32]bool // Чёрный список
	ExcludeUsers        map[string]bool // Исключить пользователей (по имени или SID)
	ExcludeSources      map[string]bool // Исключить источники
	MinEventType        uint16          // Мин. тип: 1=Error, 2=Warning, 4=Info, 8=AuditSuccess
	SendCriticalOnly    bool            // Отправлять только критические
	MaxEventsPerCheck   int             // Лимит событий за одну проверку
	GroupSimilarEvents  bool            // Группировать дубликаты
	GroupIntervalSec    int             // Интервал группировки в секундах
	IncludeSystemEvents bool            // Включать события от SYSTEM/служб
	MinEventLevel       uint16
	MaxEventLevel       uint16
	GroupInterval       int
}

// EventLogMonitor — основной тип монитора
type EventLogMonitor struct {
	hLog       windows.Handle
	cfg        *MonitorConfig
	subscribed bool
	lastRead   uint32
	sentCache  map[string]time.Time // hash -> время отправки (для группировки)
	startTime  uint32
}

// ============================================================================
// КОНСТРУКТОРЫ
// ============================================================================

// NewEventLogMonitor создаёт новый экземпляр монитора
func NewEventLogMonitor(cfg *MonitorConfig) *EventLogMonitor {
	if cfg == nil {
		cfg = &MonitorConfig{
			LogName:             "Security",
			MaxEventsPerCheck:   10,
			GroupSimilarEvents:  true,
			GroupIntervalSec:    300,
			IncludeSystemEvents: false, // По умолчанию исключаем SYSTEM
		}
	}
	return &EventLogMonitor{
		cfg:       cfg,
		lastRead:  0,
		sentCache: make(map[string]time.Time),
	}
}

// ============================================================================
// УПРАВЛЕНИЕ ПОДКЛЮЧЕНИЕМ
// ============================================================================

// Open открывает подключение к журналу событий
func (m *EventLogMonitor) Open() error {
	if m.subscribed {
		return nil
	}

	logName, err := syscall.UTF16PtrFromString(m.cfg.LogName)
	if err != nil {
		return fmt.Errorf("ошибка конвертации имени журнала: %w", err)
	}

	// NULL = локальный компьютер
	hLog, err := openEventLog(nil, logName)
	if err != nil {
		return fmt.Errorf("не удалось открыть журнал '%s': %w", m.cfg.LogName, err)
	}

	m.hLog = hLog
	m.subscribed = true
	m.lastRead = 0 // 0 = читать с конца (только новые события)
	log.Printf("📖 Открыт журнал событий: %s", m.cfg.LogName)
	return nil
}

// Close закрывает подключение к журналу
func (m *EventLogMonitor) Close() {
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
// ReadEvents читает новые события с применением всех фильтров
func (m *EventLogMonitor) ReadEvents() ([]WindowsEvent, error) {
	var events []WindowsEvent

	if !m.subscribed || m.hLog == 0 {
		return events, nil
	}

	// === ИСПРАВЛЕНИЕ: всегда читаем с последней известной позиции ===
	var flags uint32
	var offset uint32

	if m.lastRead == 0 {
		// Первый запуск: читаем с конца журнала (только новые события)
		// Используем BACKWARDS_READ чтобы найти последнюю запись
		flags = EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ
		offset = 0 // 0 = начать с oldest, но мы сразу перейдём к newest

		// Получаем количество записей в журнале
		totalRecords, err := m.getNumberOfEventLogRecords()
		if err == nil && totalRecords > 0 {
			// Начинаем с последней записи
			offset = totalRecords
			flags = EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ
		}
	} else {
		// Последующие запуски: продолжаем с lastRead + 1
		flags = EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ
		offset = m.lastRead + 1 // ← ВАЖНО: следующая запись после последней прочитанной
	}

	// === ОТЛАДКА: логирование позиции чтения ===
	log.Printf("🔍 Чтение журнала: flags=%d, offset=%d, lastRead=%d", flags, offset, m.lastRead)

	const bufSize = 64 * 1024
	buffer := make([]byte, bufSize)
	var bytesRead, minBytesNeeded uint32

	for {
		err := readEventLog(m.hLog, flags, offset, &buffer[0], bufSize, &bytesRead, &minBytesNeeded)
		if err != nil {
			if err == syscall.Errno(259) { // ERROR_NO_MORE_ITEMS
				break
			}
			if err != syscall.Errno(0) {
				log.Printf("⚠️ Ошибка чтения журнала: %v", err)
			}
			break
		}

		if bytesRead == 0 {
			break
		}

		// === ОТЛАДКА: сколько байт прочитано ===
		log.Printf("📦 Прочитано байт: %d", bytesRead)

		parsed := m.parseBuffer(buffer[:bytesRead])
		log.Printf("🔎 Распарсено событий: %d", len(parsed))

		for _, event := range parsed {
			// === ОТЛАДКА: логирование ВСЕХ событий перед фильтрацией ===
			log.Printf("📋 Событие: ID=%d, User='%s', SID='%s', Source='%s', RecordNumber=%d",
				event.EventID, event.UserName, event.UserSID, event.Source, event.RecordNumber)

			if m.shouldProcessEvent(event) {
				if m.cfg.GroupSimilarEvents && m.isDuplicate(event) {
					log.Printf("🔄 Пропущен дубликат: #%d", event.EventID)
					continue
				}

				events = append(events, event)

				// === ВАЖНО: обновляем lastRead ===
				if event.RecordNumber > m.lastRead {
					m.lastRead = event.RecordNumber
					log.Printf("💾 Обновлено lastRead: %d", m.lastRead)
				}

				if m.cfg.GroupSimilarEvents {
					m.sentCache[m.getEventHash(event)] = time.Now()
				}
			} else {
				log.Printf("🚫 Отфильтровано: #%d", event.EventID)
			}

			if len(events) >= m.cfg.MaxEventsPerCheck {
				log.Printf("⚠️ Достигнут лимит событий: %d", m.cfg.MaxEventsPerCheck)
				return events, nil
			}
		}

		if bytesRead < bufSize {
			break
		}
	}

	m.cleanupSentCache()

	if len(events) > 0 {
		log.Printf("📊 Найдено событий после фильтрации: %d", len(events))
	} else {
		log.Printf("ℹ️ Событий для отправки нет")
	}

	return events, nil
}

// ============================================================================
// ДОПОЛНИТЕЛЬНЫЕ WINDOWS API
// ============================================================================

// shouldProcessEvent применяет все фильтры конфигурации
func (m *EventLogMonitor) shouldProcessEvent(e WindowsEvent) bool {
	// 1. Белый список EventIDs (если задан)
	if len(m.cfg.IncludeEventIDs) > 0 && !m.cfg.IncludeEventIDs[e.EventID] {
		return false
	}

	// 2. Чёрный список EventIDs
	if m.cfg.ExcludeEventIDs[e.EventID] {
		return false
	}

	// 3. Исключение пользователей (по имени или SID)
	if m.isExcludedUser(e.UserName) || m.isExcludedUser(e.UserSID) {
		return false
	}

	// 4. Исключение системных событий (если отключено в конфиге)
	if !m.cfg.IncludeSystemEvents && m.isSystemAccount(e.UserName, e.UserSID) {
		return false
	}

	// 5. Исключение источников
	if m.cfg.ExcludeSources[e.Source] {
		return false
	}

	// 6. Фильтр по типу события
	if m.cfg.MinEventType > 0 && e.EventType < m.cfg.MinEventType {
		return false
	}

	// 7. Только критические события
	if m.cfg.SendCriticalOnly && !CriticalEventIDs[e.EventID] {
		return false
	}

	return true
}

// isExcludedUser проверяет, исключён ли пользователь по имени или SID
func (m *EventLogMonitor) isExcludedUser(identifier string) bool {
	if identifier == "" {
		return false
	}

	// Нормализуем: убираем домен (DOMAIN\user -> user)
	parts := strings.Split(identifier, "\\")
	username := strings.TrimSpace(parts[len(parts)-1])

	// Проверяем в конфигурации (регистронезависимо)
	upperName := strings.ToUpper(username)
	upperID := strings.ToUpper(identifier)

	return m.cfg.ExcludeUsers[identifier] ||
		m.cfg.ExcludeUsers[username] ||
		m.cfg.ExcludeUsers[upperName] ||
		m.cfg.ExcludeUsers[upperID]
}

// isSystemAccount проверяет, является ли учётка системной
func (m *EventLogMonitor) isSystemAccount(username, sid string) bool {
	// Проверка по имени
	upperUser := strings.ToUpper(username)
	if upperUser == "SYSTEM" || upperUser == "LOCAL SERVICE" ||
		upperUser == "NETWORK SERVICE" || upperUser == "IUSR" {
		return true
	}

	// Проверка по SID
	return SystemSIDs[sid] != "" || strings.HasPrefix(sid, "S-1-5-18") ||
		strings.HasPrefix(sid, "S-1-5-19") || strings.HasPrefix(sid, "S-1-5-20")
}

// getEventHash создаёт хеш для группировки одинаковых событий
func (m *EventLogMonitor) getEventHash(e WindowsEvent) string {
	// Группируем по: EventID + пользователь + источник + первые 100 символов сообщения
	msg := e.Message
	if len(msg) > 100 {
		msg = msg[:100]
	}
	return fmt.Sprintf("%d|%s|%s|%s", e.EventID, e.UserName, e.Source, msg)
}

// isDuplicate проверяет, было ли похожее событие недавно отправлено
func (m *EventLogMonitor) isDuplicate(e WindowsEvent) bool {
	hash := m.getEventHash(e)
	if lastSent, exists := m.sentCache[hash]; exists {
		if time.Since(lastSent).Seconds() < float64(m.cfg.GroupIntervalSec) {
			return true
		}
	}
	return false
}

// cleanupSentCache удаляет старые записи кэша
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

// parseBuffer извлекает события из сырого буфера
func (m *EventLogMonitor) parseBuffer(buf []byte) []WindowsEvent {
	var events []WindowsEvent
	offset := 0

	for offset < len(buf) {
		// Минимальный размер заголовка EVENTLOGRECORD = 48 байт
		if offset+48 > len(buf) {
			break
		}

		// Читаем длину записи (первые 4 байта — little-endian uint32)
		recordLen := *(*uint32)(unsafe.Pointer(&buf[offset]))
		if recordLen == 0 || recordLen > uint32(len(buf)-offset) {
			break
		}

		// Парсим одну запись
		if event := m.parseRecord(buf[offset : offset+int(recordLen)]); event != nil {
			events = append(events, *event)
		}

		offset += int(recordLen)
	}

	return events
}

// parseRecord парсит одну EVENTLOGRECORD в WindowsEvent
func (m *EventLogMonitor) parseRecord(buf []byte) *WindowsEvent {
	if len(buf) < 48 {
		return nil
	}

	rec := (*eventLogRecord)(unsafe.Pointer(&buf[0]))

	event := &WindowsEvent{
		EventID:       rec.EventID & 0xFFFF, // младшие 16 бит = настоящий EventID
		EventType:     rec.EventType,
		EventCategory: rec.EventCategory,
		RecordNumber:  rec.RecordNumber,
		TimeCreated:   time.Unix(int64(rec.TimeGenerated), 0),
		Computer:      "localhost",
		Strings:       []string{},
	}

	// Извлекаем строковые данные (источник, сообщение, пользователь)
	strings := m.extractStrings(buf, rec)
	event.Strings = strings

	// Первая строка обычно = источник события
	if len(strings) > 0 {
		event.Source = strings[0]
	}

	// Вторая строка обычно = сообщение (может быть пустым)
	if len(strings) > 1 {
		event.Message = strings[1]
	}

	// Формируем сообщение по умолчанию, если пустое
	if event.Message == "" {
		if desc, ok := TrackedEventIDs[event.EventID]; ok {
			event.Message = desc
		} else {
			event.Message = fmt.Sprintf("Событие #%d", event.EventID)
		}
	}

	// Извлекаем имя пользователя и SID
	event.UserName, event.UserSID = m.extractUser(buf, rec, strings)

	// Ограничиваем длину сообщения для уведомлений
	if len(event.Message) > 1000 {
		event.Message = event.Message[:1000] + "..."
	}

	return event
}

// extractStrings извлекает все UTF-16 строки из записи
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

		// Ищем конец UTF-16 строки (два нулевых байта)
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

// extractUser извлекает имя пользователя и SID из записи
func (m *EventLogMonitor) extractUser(buf []byte, rec *eventLogRecord, str []string) (string, string) {
	var username, sid string

	// Если есть SID в записи
	if rec.UserSidLength > 0 && rec.UserSidOffset > 0 {
		sidOffset := int(rec.UserSidOffset)
		if sidOffset < len(buf) {
			// SID хранится в бинарном формате — для простоты ищем в строках
			// Полная реализация требует ConvertSidToStringSidW
		}
	}

	// Ищем имя пользователя и SID в строках события
	for _, s := range str {
		// SID имеет формат S-1-5-...
		if strings.HasPrefix(s, "S-1-5-") && len(s) > 10 {
			if sid == "" {
				sid = s
			}
			continue
		}

		// Имя пользователя: не пустое, не слишком длинное, не содержит спецсимволов
		trimmed := strings.TrimSpace(s)
		if trimmed != "" && len(trimmed) < 50 && !strings.ContainsAny(trimmed, "{}[]()<>") {
			// Исключаем очевидные не-имена
			upper := strings.ToUpper(trimmed)
			if !strings.Contains(upper, "SECURITY") &&
				!strings.Contains(upper, "AUDIT") &&
				!strings.Contains(upper, "EVENT") {
				if username == "" {
					username = trimmed
				}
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

// utf16LEBytesToString конвертирует little-endian UTF-16 bytes в string
func utf16LEBytesToString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	// Обрезаем нечётный байт если есть
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	// Конвертируем []byte → []uint16 (little-endian)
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

// openEventLog открывает журнал событий на указанном сервере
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

// readEventLog читает записи из открытого журнала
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

// closeEventLog закрывает дескриптор журнала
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
// getNumberOfEventLogRecords получает общее количество записей в журнале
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

// FormatUserName возвращает понятное имя пользователя
func FormatUserName(username, sid string) string {
	// Если есть понятное имя — используем его
	if username != "" && username != "SYSTEM" {
		return username
	}

	// Преобразуем известные SID
	if name, ok := SystemSIDs[sid]; ok {
		return name
	}

	// Если только SID — возвращаем как есть
	if sid != "" {
		return sid
	}

	return "Неизвестный пользователь"
}

// GetEventDescription возвращает описание события с пояснениями
func GetEventDescription(event WindowsEvent) string {
	// Базовое описание из карты
	desc, ok := TrackedEventIDs[event.EventID]
	if !ok {
		desc = fmt.Sprintf("Событие #%d", event.EventID)
	}

	// Добавляем пояснение для системных аккаунтов
	if event.UserName == "SYSTEM" || event.UserSID == "S-1-5-18" {
		desc += " (системное событие)"
	}

	// Добавляем тип события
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
