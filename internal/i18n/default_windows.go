//go:build windows

package i18n

import "golang.org/x/sys/windows"

func systemDefault() Lang {
	language, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetUserDefaultUILanguage").Call()
	if language&0x3ff == 0x19 {
		return Ru
	}
	return En
}
