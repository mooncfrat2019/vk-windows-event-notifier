package eventlog

import (
	"encoding/json"
	"os"
	"path/filepath"
)

type State struct {
	LastRead uint32 `json:"last_read"`
}

func LoadState(logName string) (*State, error) {
	stateFile := getStateFilePath(logName)

	data, err := os.ReadFile(stateFile)
	if err != nil {
		// Файла нет — создаём новый state
		return &State{LastRead: 0}, nil
	}

	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return &State{LastRead: 0}, nil
	}

	return &state, nil
}

func SaveState(logName string, state *State) error {
	stateFile := getStateFilePath(logName)

	// Создаём директорию если нет
	dir := filepath.Dir(stateFile)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(stateFile, data, 0644)
}

func getStateFilePath(logName string) string {
	return filepath.Join("state", logName+".json")
}
