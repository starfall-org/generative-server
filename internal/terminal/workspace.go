package terminal

import (
	"errors"
	"os"
	"path/filepath"
)

const workspacePageSize = 200

type Workspace struct {
	Name string `json:"name"`
	PWD  string `json:"pwd"`
}

type WorkspacePage struct {
	PWD        string      `json:"pwd"`
	Workspaces []Workspace `json:"workspaces"`
	NextAfter  string      `json:"next_after,omitempty"`
}

func NewManager(browseDir string) (*Manager, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	home, err := resolveWorkspace(homeDir)
	if err != nil {
		return nil, err
	}
	if browseDir == "" {
		browseDir = home.PWD
	}
	browseDir, err = filepath.Abs(browseDir)
	if err != nil {
		return nil, err
	}
	start, err := resolveWorkspace(browseDir)
	if err != nil {
		return nil, err
	}
	return &Manager{terms: make(map[string]*terminal), home: home.PWD, browseDir: start.PWD}, nil
}

func resolveWorkspace(pwd string) (Workspace, error) {
	if !filepath.IsAbs(pwd) {
		return Workspace{}, errors.New("workspace pwd must be an absolute path")
	}
	pwd = filepath.Clean(pwd)
	info, err := os.Stat(pwd)
	if err != nil {
		return Workspace{}, err
	}
	if !info.IsDir() {
		return Workspace{}, errors.New("workspace pwd must refer to a directory")
	}
	return Workspace{Name: filepath.Base(pwd), PWD: pwd}, nil
}

func (m *Manager) Workspaces(pwd, after string) (WorkspacePage, error) {
	if pwd == "" {
		pwd = m.browseDir
	}
	if !filepath.IsAbs(pwd) {
		return WorkspacePage{}, errors.New("workspace pwd must be an absolute path")
	}
	pwd = filepath.Clean(pwd)
	entries, err := os.ReadDir(pwd)
	if err != nil {
		return WorkspacePage{}, err
	}
	page := WorkspacePage{PWD: pwd, Workspaces: []Workspace{}}
	for _, entry := range entries {
		name := entry.Name()
		if name <= after {
			continue
		}
		path := filepath.Join(pwd, name)
		if !entry.IsDir() {
			if entry.Type()&os.ModeSymlink == 0 {
				continue
			}
			info, err := os.Stat(path)
			if err != nil || !info.IsDir() {
				continue
			}
		}
		if len(page.Workspaces) == workspacePageSize {
			page.NextAfter = page.Workspaces[len(page.Workspaces)-1].Name
			break
		}
		page.Workspaces = append(page.Workspaces, Workspace{Name: name, PWD: path})
	}
	return page, nil
}
