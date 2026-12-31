package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestQR(t *testing.T) {
	rows, err := qrRows("knock://example")
	if err != nil {
		t.Fatal(err)
	}
	n := len(rows)
	if n < 21 || n%4 != 1 {
		t.Fatalf("a QR code is 21, 25, 29... squares wide, this one is %d", n)
	}
	for _, r := range rows {
		if len(r) != n || strings.Trim(r, "01") != "" {
			t.Fatalf("row %q is not %d squares", r, n)
		}
	}
	// Every QR code has the same mark in three corners: a dark ring, a light one, a dark middle.
	for i, want := range []string{"1111111", "1000001", "1011101", "1011101", "1011101", "1000001", "1111111"} {
		if rows[i][:7] != want || rows[i][n-7:] != want || rows[n-7+i][:7] != want {
			t.Fatalf("row %d of a corner mark is wrong", i)
		}
	}
	if _, err := qrRows(strings.Repeat("x", 5000)); err == nil {
		t.Fatal("5000 letters fit no QR code")
	}

	var out bytes.Buffer
	if err := printQR(&out, "knock://example"); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != (n+4+1)/2 {
		t.Fatalf("%d squares and the edge make %d lines, not %d", n, (n+4+1)/2, len(lines))
	}
	for _, l := range lines {
		l = strings.TrimSuffix(strings.TrimPrefix(l, "\x1b[30;107m"), "\x1b[0m")
		if got := len([]rune(l)); got != n+8 {
			t.Fatalf("a line is %d wide, not %d", got, n+8)
		}
	}
}

func TestLinkQR(t *testing.T) {
	ask := func(text string) (any, error) {
		body, _ := json.Marshal(map[string]string{"link": text})
		return linkQR(context.Background(), nil, body)
	}
	if _, err := ask("https://example.com/"); err == nil {
		t.Fatal("drew something that is not a knock link")
	}
	if _, err := ask(""); err == nil {
		t.Fatal("drew nothing at all")
	}
}
