package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"rsc.io/qr"

	"github.com/HenryCooper86/knock-knock/internal/link"
)

// qrRows draws text as a QR code: one string for each row, with a 1 for
// every dark square. The light edge a reader needs is not part of it.
func qrRows(text string) ([]string, error) {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return nil, fmt.Errorf("this is too long for a QR code: %w", err)
	}
	rows := make([]string, c.Size)
	for y := range rows {
		row := make([]byte, c.Size)
		for x := range row {
			row[x] = '0'
			if c.Black(x, y) {
				row[x] = '1'
			}
		}
		rows[y] = string(row)
	}
	return rows, nil
}

// printQR writes text as a QR code for a terminal, two rows of squares to a
// line of text. It sets both colours itself, so the code is dark on light
// whatever the terminal's own colours are.
func printQR(w io.Writer, text string) error {
	rows, err := qrRows(text)
	if err != nil {
		return err
	}
	const edge = 2
	n := len(rows)
	dark := func(x, y int) bool { return x >= 0 && y >= 0 && x < n && y < n && rows[y][x] == '1' }
	var b strings.Builder
	for y := -edge; y < n+edge; y += 2 {
		b.WriteString("\x1b[30;107m")
		for x := -edge * 2; x < n+edge*2; x++ {
			switch top, bottom := dark(x, y), dark(x, y+1); {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteByte(' ')
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// linkQR is for the dashboard: the QR code of a link that the page already
// shows, so that a phone can scan it. It draws links and nothing else.
func linkQR(_ context.Context, _ *session, body []byte) (any, error) {
	in, err := read[struct{ Link string }](body)
	if err != nil {
		return nil, err
	}
	if _, err := link.Parse(in.Link); err != nil {
		return nil, errors.New("that is not a knock link")
	}
	rows, err := qrRows(in.Link)
	return map[string]any{"rows": rows}, err
}
