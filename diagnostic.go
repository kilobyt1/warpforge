package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// Only inspect an explicitly provided file, never discover a user's logs on
// startup. No raw lines, paths, identifiers, or account details enter reports.
const logTail = 8 << 20

var regionCode = regexp.MustCompile(`(?i)\bDetected location:\s*([a-z]{2})\b`)

type logSummary struct {
	Auth          string
	Country       string
	Regional      int
	RateLimited   int
	NetworkErrors int
	Shortened     bool
}

func inspectLog(path string) (logSummary, error) {
	// Opening a named pipe can block indefinitely. Check before opening and
	// then recheck the descriptor in case the path changed.
	info, err := os.Stat(path)
	if err != nil {
		return logSummary{}, errors.New(tr("не удалось найти выбранный журнал", "cannot locate the selected log"))
	}
	if !info.Mode().IsRegular() {
		return logSummary{}, errors.New(tr("нужен обычный файл журнала", "expected a regular log file"))
	}
	f, err := os.Open(path)
	if err != nil {
		return logSummary{}, errors.New(tr("не удалось открыть выбранный журнал", "cannot open the selected log"))
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return logSummary{}, errors.New(tr("нужен обычный файл журнала", "expected a regular log file"))
	}
	return readLogTail(f, info.Size())
}

func readLogTail(r io.ReaderAt, size int64) (logSummary, error) {
	s := logSummary{Auth: "unknown", Shortened: size > logTail}
	start := max(int64(0), size-logTail)
	data, err := io.ReadAll(io.NewSectionReader(r, start, size-start))
	if err != nil {
		return logSummary{}, errors.New("cannot read log")
	}
	if start > 0 {
		_, data, _ = bytes.Cut(data, []byte{'\n'})
	}
	for raw := range bytes.Lines(data) {
		line := string(raw)
		if strings.Contains(line, "Starting language server process with pid") {
			s = logSummary{Auth: "unknown", Shortened: s.Shortened}
		}
		if strings.Contains(line, "[auth-status]") && strings.Contains(line, "valid=false") {
			s.Auth = "invalid"
		} else if strings.Contains(line, "Auth succeeded") || strings.Contains(line, "[auth-status]") && strings.Contains(line, "valid=true") {
			s.Auth = "valid"
		}
		if strings.Contains(line, "LOCATION_NOT_ELIGIBLE") || strings.Contains(line, "User location is not supported") || strings.Contains(line, "location is not eligible for this service") {
			s.Regional++
			if m := regionCode.FindStringSubmatch(line); m != nil {
				s.Country = strings.ToUpper(m[1])
			}
		}
		if strings.Contains(line, "HTTP 429") || strings.Contains(line, "code 429") || strings.Contains(line, "RESOURCE_EXHAUSTED") {
			s.RateLimited++
		}
		if strings.Contains(line, "i/o timeout") || strings.Contains(line, "TLS handshake timeout") || strings.Contains(line, "no such host") || strings.Contains(line, "connection refused") {
			s.NetworkErrors++
		}
	}
	return s, nil
}

func (s logSummary) print(out io.Writer) {
	fmt.Fprintln(out, tr("Antigravity · локальная проверка последнего запуска", "Antigravity · local check of the latest session"))
	if s.Shortened {
		fmt.Fprintln(out, tr("Отчёт ограничен последними 8 МиБ.", "Report limited to the last 8 MiB."))
	}
	status := map[string]string{
		"valid":   tr("в журнале есть успешный вход", "sign-in recorded"),
		"invalid": tr("сессия недействительна, проверьте вход", "invalid session, check sign-in"),
		"unknown": tr("данных о входе нет", "no sign-in evidence"),
	}
	fmt.Fprintln(out, status[s.Auth])
	if s.Regional > 0 {
		fmt.Fprintf(out, tr("Строк с отказом по региону — %d", "Regional error lines — %d"), s.Regional)
		if s.Country != "" {
			fmt.Fprintf(out, " (%s)", s.Country)
		}
		fmt.Fprintln(out)
	} else {
		fmt.Fprintln(out, tr("В просмотренных строках нет явного отказа по региону.", "No explicit regional denial in the inspected lines."))
	}
	if s.RateLimited > 0 {
		fmt.Fprintf(out, tr("Строк с ограничением квоты или частоты — %d\n", "Quota or rate limit lines — %d\n"), s.RateLimited)
	}
	if s.NetworkErrors > 0 {
		fmt.Fprintf(out, tr("Строк с сетевыми ошибками — %d\n", "Network error lines — %d\n"), s.NetworkErrors)
	}
	fmt.Fprintln(out, tr("Это история приложения. Доступность модели сейчас не проверялась.", "This describes past activity. Current model access was not tested."))
}
