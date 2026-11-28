package main

import "testing"

func TestUpdateCommandArguments(t *testing.T) {
	if err := run([]string{"update", "--help"}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"update", "unexpected"},
		{"update", "--check", "--force"},
		{"update", "--unknown"},
		{"update", "--tag", "../invalid"},
	} {
		if err := run(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
