// Package selfupdate installs verified binaries from the project's GitHub releases.
package selfupdate

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	repository  = "starfall-org/generative-server"
	maxMetadata = 4 << 20
	maxBinary   = 256 << 20
)

var releaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?$`)

// Options selects the latest published release (including prereleases) or an
// explicitly pinned tag. Check never modifies the executable.
type Options struct {
	Current, Tag, Executable, GOOS, GOARCH string
	Check, Force                           bool
}

type Result struct {
	Tag, Executable   string
	Updated, UpToDate bool
}

type updater struct {
	client         *http.Client
	api, downloads string
}

func Run(ctx context.Context, opts Options) (Result, error) {
	client := &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 || !trustedURL(req.URL) {
				return errors.New("untrusted release download redirect")
			}
			return nil
		},
	}
	u := updater{client, "https://api.github.com/repos/" + repository + "/releases", "https://github.com/" + repository + "/releases/download"}
	return u.run(ctx, opts)
}

func trustedURL(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return false
	}
	switch u.Hostname() {
	case "github.com", "api.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com":
		return true
	}
	return false
}

func assetName(goos, arch string) (string, error) {
	if (goos != "linux" && goos != "darwin") || (arch != "amd64" && arch != "arm64") {
		return "", fmt.Errorf("no prebuilt release for %s/%s", goos, arch)
	}
	return "serverside-" + goos + "-" + arch, nil
}

func (u updater) get(ctx context.Context, address string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "generative-self-update")
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("release server returned HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

func (u updater) metadata(ctx context.Context, address string) ([]byte, error) {
	resp, err := u.get(ctx, address)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadata+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxMetadata {
		return nil, errors.New("release metadata exceeds size limit")
	}
	return b, nil
}

func (u updater) latest(ctx context.Context) (string, error) {
	b, err := u.metadata(ctx, u.api+"?per_page=30")
	if err != nil {
		return "", fmt.Errorf("list releases: %w", err)
	}
	var releases []struct {
		Tag       string    `json:"tag_name"`
		Draft     bool      `json:"draft"`
		Published time.Time `json:"published_at"`
	}
	if err = json.Unmarshal(b, &releases); err != nil {
		return "", fmt.Errorf("decode releases: %w", err)
	}
	var latest time.Time
	var tag string
	for _, r := range releases {
		if !r.Draft && r.Published.After(latest) {
			latest, tag = r.Published, r.Tag
		}
	}
	if tag == "" {
		return "", errors.New("no published release found")
	}
	return tag, nil
}

func checksum(manifest []byte, asset string) (string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(manifest)))
	var expected string
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || strings.TrimPrefix(fields[1], "*") != asset {
			continue
		}
		if expected != "" || len(fields) != 2 || len(fields[0]) != 64 {
			return "", errors.New("invalid or duplicate binary checksum")
		}
		if _, err := hex.DecodeString(fields[0]); err != nil {
			return "", errors.New("invalid binary checksum")
		}
		expected = strings.ToLower(fields[0])
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	if expected == "" {
		return "", errors.New("missing binary checksum")
	}
	return expected, nil
}

func (u updater) run(ctx context.Context, opts Options) (Result, error) {
	asset, err := assetName(opts.GOOS, opts.GOARCH)
	if err != nil {
		return Result{}, err
	}
	tag := opts.Tag
	if tag == "" {
		tag, err = u.latest(ctx)
		if err != nil {
			return Result{}, err
		}
	}
	if !releaseTag.MatchString(tag) {
		return Result{}, errors.New("invalid release tag (expected vMAJOR.MINOR.PATCH[-PRERELEASE])")
	}
	result := Result{Tag: tag, Executable: opts.Executable, UpToDate: tag == opts.Current}
	if opts.Check || (result.UpToDate && !opts.Force) {
		return result, nil
	}
	path, err := filepath.EvalSymlinks(opts.Executable)
	if err != nil {
		return result, fmt.Errorf("resolve executable: %w", err)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return result, err
	}
	result.Executable = path
	original, err := os.Stat(path)
	if err != nil {
		return result, err
	}
	if !original.Mode().IsRegular() || original.Mode().Perm()&0111 == 0 {
		return result, errors.New("update target is not a regular executable")
	}
	base := u.downloads + "/" + tag + "/"
	manifest, err := u.metadata(ctx, base+"SHA256SUMS")
	if err != nil {
		return result, fmt.Errorf("download checksums: %w", err)
	}
	expected, err := checksum(manifest, asset)
	if err != nil {
		return result, err
	}

	// Stage on the same filesystem, initially private and nonexecutable.
	file, err := os.CreateTemp(filepath.Dir(path), ".generative-update-*")
	if err != nil {
		return result, fmt.Errorf("stage update (directory must be writable): %w", err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	resp, err := u.get(ctx, base+asset)
	if err != nil {
		return result, fmt.Errorf("download binary: %w", err)
	}
	defer resp.Body.Close()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(resp.Body, maxBinary+1))
	if err != nil {
		return result, fmt.Errorf("write binary: %w", err)
	}
	if n == 0 || n > maxBinary {
		return result, errors.New("invalid release binary size")
	}
	if hex.EncodeToString(hash.Sum(nil)) != expected {
		return result, errors.New("SHA-256 checksum mismatch; executable was not replaced")
	}
	if err = file.Chmod(original.Mode().Perm()); err != nil {
		return result, err
	}
	if err = file.Sync(); err != nil {
		return result, err
	}
	if err = file.Close(); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// Avoid overwriting another updater's replacement while downloading.
	current, err := os.Lstat(path)
	if err != nil {
		return result, err
	}
	if !os.SameFile(original, current) || original.Size() != current.Size() || !original.ModTime().Equal(current.ModTime()) {
		return result, errors.New("executable changed during update; retry")
	}
	if err = os.Rename(file.Name(), path); err != nil {
		return result, fmt.Errorf("replace executable: %w", err)
	}
	result.Updated = true
	return result, nil
}
