package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

// ==========================================
// SETTINGS PAGE
// ==========================================
//
// Scan-wide defaults the dashboard's Settings page edits, kept in the
// system_settings table of dorm_engine.db as key/value rows.

// ScanSettings are the engine defaults every scan starts from.
type ScanSettings struct {
	// EngineWorkers is how many requests one plugin run may have in
	// flight. A scan with a WAF Bypass delay always sends one at a time.
	EngineWorkers int `json:"engineWorkers"`
	// PluginTimeLimit and HeavyTimeLimit (seconds) are how long a plugin
	// may run on one target before the engine stops it; heavy engines
	// (payload grids) get their own.
	PluginTimeLimit int `json:"pluginTimeLimit"`
	HeavyTimeLimit  int `json:"heavyTimeLimit"`
}

var defaultScanSettings = ScanSettings{EngineWorkers: 8, PluginTimeLimit: 150, HeavyTimeLimit: 300}

// settingRange is each value's allowed range.
var settingRange = map[string][2]int{
	"engineWorkers":   {1, 16},
	"pluginTimeLimit": {30, 3600},
	"heavyTimeLimit":  {30, 3600},
}

func (s ScanSettings) values() map[string]int {
	return map[string]int{"engineWorkers": s.EngineWorkers, "pluginTimeLimit": s.PluginTimeLimit, "heavyTimeLimit": s.HeavyTimeLimit}
}

func (s *ScanSettings) set(key string, v int) {
	switch key {
	case "engineWorkers":
		s.EngineWorkers = v
	case "pluginTimeLimit":
		s.PluginTimeLimit = v
	case "heavyTimeLimit":
		s.HeavyTimeLimit = v
	}
}

func (s ScanSettings) pluginLimit(heavy bool) time.Duration {
	if heavy {
		return time.Duration(s.HeavyTimeLimit) * time.Second
	}
	return time.Duration(s.PluginTimeLimit) * time.Second
}

// GetScanSettings reads the Settings page values; a missing or out-of-range
// value keeps its default.
func (s *StorageManager) GetScanSettings() ScanSettings {
	out := defaultScanSettings
	s.Mutex.RLock()
	defer s.Mutex.RUnlock()
	var rows []struct{ Key, Value string }
	if err := s.db.Raw("SELECT key, value FROM system_settings").Scan(&rows).Error; err != nil {
		return out
	}
	for _, r := range rows {
		lim, ok := settingRange[r.Key]
		if !ok {
			continue
		}
		if v, err := strconv.Atoi(r.Value); err == nil && v >= lim[0] && v <= lim[1] {
			out.set(r.Key, v)
		}
	}
	return out
}

// SaveScanSettings stores the values (already range-checked).
func (s *StorageManager) SaveScanSettings(v ScanSettings) error {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	tx := s.db.Begin()
	for k, val := range v.values() {
		if err := tx.Exec("DELETE FROM system_settings WHERE key = ?", k).Error; err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Exec("INSERT INTO system_settings (key, value) VALUES (?, ?)", k, strconv.Itoa(val)).Error; err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit().Error
}

// handleSettings: GET the values with their defaults and ranges, POST new ones.
func handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"values": DB.GetScanSettings(), "defaults": defaultScanSettings, "ranges": settingRange})
	case http.MethodPost:
		var in map[string]int
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid settings JSON")
			return
		}
		cur := DB.GetScanSettings()
		for k, v := range in {
			lim, ok := settingRange[k]
			if !ok {
				writeJSONError(w, http.StatusBadRequest, "unknown setting "+k)
				return
			}
			if v < lim[0] || v > lim[1] {
				writeJSONError(w, http.StatusBadRequest, k+" must be from "+strconv.Itoa(lim[0])+" to "+strconv.Itoa(lim[1]))
				return
			}
			cur.set(k, v)
		}
		if err := DB.SaveScanSettings(cur); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"values": cur})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}
