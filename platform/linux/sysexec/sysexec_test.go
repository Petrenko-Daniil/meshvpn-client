package sysexec

import (
	"context"
	"reflect"
	"testing"
)

func TestWithCLocale(t *testing.T) {
	got := withCLocale([]string{"PATH=/bin", "LC_ALL=ru_RU.UTF-8", "LANG=ru_RU.UTF-8", "LC_ALL=de_DE.UTF-8"})
	want := []string{"PATH=/bin", "LANG=ru_RU.UTF-8", "LC_ALL=C"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestExecSetsCLocale(t *testing.T) {
	t.Setenv("LC_ALL", "C.UTF-8")
	out, err := (Exec{}).Run(context.Background(), "", "sh", "-c", `printf %s "$LC_ALL"`)
	if err != nil {
		t.Fatal(err)
	}
	if out != "C" {
		t.Fatalf("LC_ALL=%q, want C", out)
	}
}
