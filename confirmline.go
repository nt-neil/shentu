package main

import "strings"

// answeredYes reports whether a confirmation line is y, as before: any case,
// spaces around it. Windows PowerShell 5.1 starts what it pipes to a program
// with a UTF-8 byte order mark ('y' | shentu chat reads "\ufeffy\r\n"), so one
// leading U+FEFF is dropped first; nothing else is loosened.
func answeredYes(line string) bool {
	line = strings.TrimPrefix(line, "\ufeff")
	return strings.EqualFold(strings.TrimSpace(line), "y")
}
