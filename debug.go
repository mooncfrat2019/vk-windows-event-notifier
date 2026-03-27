//go:build ignore
// +build ignore

package main

import (
	"log"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func main() {
	log.Println("🔍 Тест чтения Event Log...")

	// Открываем журнал Security
	logName, _ := syscall.UTF16PtrFromString("Security")
	hLog, err := openEventLog(nil, logName)
	if err != nil {
		log.Fatalf("❌ Не удалось открыть журнал: %v", err)
	}
	defer closeEventLog(hLog)

	log.Println("✅ Журнал открыт")

	// Читаем последние 10 записей
	flags := uint32(0x0001 | 0x0008) // SEQUENTIAL | BACKWARDS
	offset := uint32(0)

	const bufSize = 64 * 1024
	buffer := make([]byte, bufSize)
	var bytesRead, minBytesNeeded uint32

	err = readEventLog(hLog, flags, offset, &buffer[0], bufSize, &bytesRead, &minBytesNeeded)
	if err != nil {
		log.Fatalf("❌ Ошибка чтения: %v", err)
	}

	log.Printf("📦 Прочитано байт: %d", bytesRead)

	// Парсим записи
	offset2 := 0
	count := 0
	for offset2 < len(buffer) && count < 10 {
		if offset2+48 > len(buffer) {
			break
		}

		recordLen := *(*uint32)(unsafe.Pointer(&buffer[offset2]))
		if recordLen == 0 || offset2+int(recordLen) > len(buffer) {
			break
		}

		// Извлекаем EventID
		eventID := *(*uint32)(unsafe.Pointer(&buffer[offset2+20])) // ← Смещение 20, не 8!
		eventID = eventID & 0xFFFF

		// Извлекаем время
		timeGen := *(*uint32)(unsafe.Pointer(&buffer[offset2+12]))
		t := time.Unix(int64(timeGen), 0)

		// Извлекаем RecordNumber
		recordNum := *(*uint32)(unsafe.Pointer(&buffer[offset2+8]))

		log.Printf("📋 Запись #%d: EventID=%d, Time=%s, RecordNumber=%d, Length=%d",
			count, eventID, t.Format("15:04:05"), recordNum, recordLen)

		// Если это 4624 или 4634 — показываем детали
		if eventID == 4624 || eventID == 4634 {
			log.Printf("  👉 НАЙДЕНО СОБЫТИЕ %d!", eventID)

			// Читаем строки
			numStrings := *(*uint16)(unsafe.Pointer(&buffer[offset2+20]))
			stringOffset := *(*uint32)(unsafe.Pointer(&buffer[offset2+32]))

			log.Printf("  📝 NumStrings: %d, StringOffset: %d", numStrings, stringOffset)

			base := int(stringOffset)
			for i := uint16(0); i < numStrings && base < len(buffer); i++ {
				end := base
				for end+1 < len(buffer) && !(buffer[end] == 0 && buffer[end+1] == 0) {
					end += 2
				}
				if end > base {
					s := utf16LEBytesToString(buffer[base:end])
					log.Printf("  📝 Строка %d: %s", i, s)
				}
				base = end + 2
			}
		}

		offset2 += int(recordLen)
		count++
	}

	log.Println("✅ Тест завершён")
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

var (
	advapi32                       = syscall.NewLazyDLL("advapi32.dll")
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
