package main

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// endings are the signals that end a program that waits at a terminal.
var endings = []os.Signal{os.Interrupt, syscall.SIGTERM}

// openTerminal opens the console itself, to read from and to write to, also
// when standard input is a file or a pipe.
func openTerminal() (in, out *os.File, err error) {
	if in, err = os.OpenFile("CONIN$", os.O_RDWR, 0); err != nil {
		return nil, nil, err
	}
	if out, err = os.OpenFile("CONOUT$", os.O_RDWR, 0); err != nil {
		in.Close()
		return nil, nil, err
	}
	return in, out, nil
}

// echoOff stops the console showing what is typed, until restore.
func echoOff(in *os.File) (restore func(), err error) {
	h := windows.Handle(in.Fd())
	var old uint32
	if err := windows.GetConsoleMode(h, &old); err != nil {
		return nil, err
	}
	if err := windows.SetConsoleMode(h, old&^windows.ENABLE_ECHO_INPUT|windows.ENABLE_LINE_INPUT|windows.ENABLE_PROCESSED_INPUT); err != nil {
		return nil, err
	}
	return func() { windows.SetConsoleMode(h, old) }, nil
}
