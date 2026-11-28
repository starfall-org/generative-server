package selfupdate

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const asset = "serverside-linux-amd64"
const oldBinary = "old executable"
const newBinary = "new executable"

func fixture(t *testing.T, manifest, binary string) (updater, *int) {
	t.Helper()
	downloads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			fmt.Fprint(w, `[
				{"tag_name":"v1.0.0","published_at":"2026-01-01T00:00:00Z"},
				{"tag_name":"v1.1.0-alpha","prerelease":true,"published_at":"2026-02-01T00:00:00Z"},
				{"tag_name":"v9.0.0","draft":true,"published_at":"2026-03-01T00:00:00Z"},
				{"tag_name":"v8.0.0","published_at":null}]`)
		case "/download/v1.1.0-alpha/SHA256SUMS":
			downloads++
			fmt.Fprint(w, manifest)
		case "/download/v1.1.0-alpha/" + asset:
			downloads++
			fmt.Fprint(w, binary)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return updater{server.Client(), server.URL + "/releases", server.URL + "/download"}, &downloads
}

func target(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "generative")
	if err := os.WriteFile(path, []byte(oldBinary), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}
func assertBinary(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("unexpected executable: %q, %v", got, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".generative-update-") {
			t.Fatal("staged file leaked")
		}
	}
}

func TestUpdateLatestPublishedAndAtomicReplace(t *testing.T) {
	u, _ := fixture(t, fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(newBinary)), asset), newBinary)
	path := target(t)
	link := filepath.Join(filepath.Dir(path), "cli")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	// Keeping the old executable open models the running process's inode.
	old, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	got, err := u.run(context.Background(), Options{Current: "v1.0.0", Executable: link, GOOS: "linux", GOARCH: "amd64"})
	if err != nil || !got.Updated || got.Tag != "v1.1.0-alpha" || got.Executable != path {
		t.Fatalf("update: %+v, %v", got, err)
	}
	assertBinary(t, path, newBinary)
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink was replaced")
	}
	info, err = os.Stat(path)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("executable permissions changed")
	}
	b := make([]byte, len(oldBinary))
	if _, err = old.Read(b); err != nil || string(b) != oldBinary {
		t.Fatal("old inode was modified")
	}
}

func TestUpdateCheckAndCurrentVersion(t *testing.T) {
	u, downloads := fixture(t, "", newBinary)
	path := target(t)
	for _, opts := range []Options{
		{Current: "v1.0.0", Check: true, Executable: path, GOOS: "linux", GOARCH: "amd64"},
		{Current: "v1.1.0-alpha", Executable: path, GOOS: "linux", GOARCH: "amd64"},
	} {
		got, err := u.run(context.Background(), opts)
		if err != nil || got.Updated || got.Tag != "v1.1.0-alpha" || got.UpToDate != (opts.Current == got.Tag) {
			t.Fatalf("%+v %v", got, err)
		}
	}
	if *downloads != 0 {
		t.Fatal("downloaded binary or manifest when no installation requested")
	}
	assertBinary(t, path, oldBinary)
}

func TestUpdateRejectsInvalidChecksumsWithoutReplacement(t *testing.T) {
	valid := fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(newBinary)), asset)
	for _, tt := range []struct{ name, manifest, binary string }{
		{"missing", "", newBinary},
		{"duplicate", valid + valid, newBinary},
		{"malformed", "not-a-hash  " + asset + "\n", newBinary},
		{"mismatch", valid, "tampered"},
		{"empty", fmt.Sprintf("%x  %s\n", sha256.Sum256(nil), asset), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			u, _ := fixture(t, tt.manifest, tt.binary)
			path := target(t)
			got, err := u.run(context.Background(), Options{Tag: "v1.1.0-alpha", Executable: path, GOOS: "linux", GOARCH: "amd64"})
			if err == nil || got.Updated {
				t.Fatal("invalid binary was accepted")
			}
			assertBinary(t, path, oldBinary)
		})
	}
}

func TestUpdateExplicitTagForceAndInvalidInputs(t *testing.T) {
	u, _ := fixture(t, fmt.Sprintf("%x *%s\n", sha256.Sum256([]byte(newBinary)), asset), newBinary)
	path := target(t)
	got, err := u.run(context.Background(), Options{Tag: "v1.1.0-alpha", Current: "v1.1.0-alpha", Force: true, Executable: path, GOOS: "linux", GOARCH: "amd64"})
	if err != nil || !got.Updated {
		t.Fatalf("force update: %+v %v", got, err)
	}
	assertBinary(t, path, newBinary)
	for _, opts := range []Options{
		{Tag: "../../bad", GOOS: "linux", GOARCH: "amd64"},
		{Tag: "v1.1.0-alpha", GOOS: "windows", GOARCH: "amd64"},
		{Tag: "v1.1.0-alpha", GOOS: "linux", GOARCH: "386"},
	} {
		if _, err := u.run(context.Background(), opts); err == nil {
			t.Fatal("accepted invalid tag or platform")
		}
	}
}

func TestReleaseAssetPlatformsAndRedirectPolicy(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		for _, arch := range []string{"amd64", "arm64"} {
			got, err := assetName(goos, arch)
			if err != nil || got != "serverside-"+goos+"-"+arch {
				t.Fatal(got, err)
			}
		}
	}
	for _, tt := range []struct {
		raw  string
		want bool
	}{
		{"https://release-assets.githubusercontent.com/path", true},
		{"https://github.com/path", true},
		{"http://github.com/path", false},
		{"https://github.com.example/path", false},
		{"https://github.com:8443/path", false},
		{"https://user@github.com/path", false},
	} {
		u, err := url.Parse(tt.raw)
		if err != nil || trustedURL(u) != tt.want {
			t.Fatal(tt)
		}
	}
}
