package main

import (
	"strings"
	"testing"
)

func TestRestoreGzipFlag(t *testing.T) {
	ctx := t.Context()
	for _, value := range []string{"", "0", "01", "-1", "+3", "1.5", "1_000", "0x10", " 5", "9223372036854775808"} {
		err := run(ctx, []string{"restore", "--gzip-database-bytes=" + value})
		if err == nil || !strings.Contains(err.Error(), "positive decimal byte count") {
			t.Fatalf("accepted %q or unexpected error %v", value, err)
		}
	}
	if err := run(ctx, []string{"restore", "--gzip-database-bytes", "100", "--gzip-database-bytes", "200"}); err == nil || !strings.Contains(err.Error(), "positive decimal byte count") {
		t.Fatalf("accepted duplicate size or unexpected error %v", err)
	}
	if err := run(ctx, []string{"backup", "--gzip-database-bytes", "100"}); err == nil || !strings.Contains(err.Error(), "flag provided but not defined") {
		t.Fatalf("backup accepted restore-only option or unexpected error %v", err)
	}
	if err := run(ctx, []string{"restore", "--gzip-database-bytes", "1234567890"}); err == nil || !strings.Contains(err.Error(), "provide --data-dir") {
		t.Fatalf("valid size did not reach destination checks: %v", err)
	}
}
