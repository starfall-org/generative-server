package node

import (
	"encoding/base64"
	"errors"

	"github.com/starfall-org/generative-server/internal/rpc"

	"github.com/starfall-org/generative-server/internal/terminal"
)

type BuiltinTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
	Enabled     bool           `json:"enabled"`
	catalogID   string
	displayName string
}

func (n *Node) builtinTools() []BuiltinTool {
	enabled := n.Terminals != nil
	return []BuiltinTool{
		{Name: "workspace_list", Description: "List child directories as workspaces, each with its name and absolute pwd.", Enabled: enabled,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"pwd": map[string]any{"type": "string"}, "after": map[string]any{"type": "string"}}}},
		{Name: "terminal_create", Description: "Open an interactive terminal in the selected workspace or the server user's home directory.", Enabled: enabled,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"rows": map[string]any{"type": "integer", "minimum": 10, "maximum": 200}, "cols": map[string]any{"type": "integer", "minimum": 20, "maximum": 400}, "pwd": map[string]any{"type": "string", "description": "Optional absolute workspace path"}}}},
		{Name: "terminal_execute", catalogID: "execute", displayName: "Execute", Description: "Send a shell command or multiline snippet to a terminal. It continues after the client disconnects.", Enabled: enabled,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"terminal_id": map[string]any{"type": "string"}, "command": map[string]any{"type": "string"}, "wait_ms": map[string]any{"type": "integer", "minimum": 0, "maximum": 3000}}, "required": []string{"terminal_id", "command"}}},
		{Name: "terminal_read", Description: "Read pending terminal stdout/stderr/PTY bytes using a bounded byte offset.", Enabled: enabled,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"terminal_id": map[string]any{"type": "string"}, "offset": map[string]any{"type": "integer", "minimum": 0}, "wait_ms": map[string]any{"type": "integer", "minimum": 0, "maximum": 3000}}, "required": []string{"terminal_id"}}},
		{Name: "terminal_close", Description: "Terminate the terminal shell and its child process group.", Enabled: enabled,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"terminal_id": map[string]any{"type": "string"}}, "required": []string{"terminal_id"}}},
		{Name: "terminal_input", Description: "Queue raw keystrokes for the terminal without adding a newline.", Enabled: enabled,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"terminal_id": map[string]any{"type": "string"}, "data_base64": map[string]any{"type": "string"}}, "required": []string{"terminal_id", "data_base64"}}},
		{Name: "terminal_resize", Description: "Set the terminal's row and column count.", Enabled: enabled,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"terminal_id": map[string]any{"type": "string"}, "rows": map[string]any{"type": "integer", "minimum": 10, "maximum": 200}, "cols": map[string]any{"type": "integer", "minimum": 20, "maximum": 400}}, "required": []string{"terminal_id", "rows", "cols"}}},
		{Name: "terminal_delete", Description: "Stop and remove a terminal session.", Enabled: enabled,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"terminal_id": map[string]any{"type": "string"}}, "required": []string{"terminal_id"}}},
		{Name: "terminal_list", Description: "List active terminals available to any paired client on this personal server.", Enabled: enabled,
			InputSchema: map[string]any{"type": "object"}},
	}
}

// toolCatalog applies the same paired-client and terminal enablement checks
// as the native terminal RPC.
func (n *Node) toolCatalog(owner string) []rpc.Tool {
	if !n.paired(owner) {
		return nil
	}
	var list []rpc.Tool
	for _, tool := range n.builtinTools() {
		if tool.Enabled && tool.catalogID != "" {
			list = append(list, rpc.Tool{ID: tool.catalogID, Name: tool.displayName, Description: tool.Description})
		}
	}
	return list
}

func (n *Node) terminalAction(msg Message) (any, error) {
	mgr := n.Terminals
	if mgr == nil {
		return nil, errors.New("terminal tools disabled; start server with --enable-terminal")
	}
	switch msg.Type {
	case "workspace_list":
		page, err := mgr.Workspaces(msg.PWD, msg.After)
		if err != nil {
			return nil, err
		}
		return struct {
			Type string `json:"type"`
			terminal.WorkspacePage
		}{Type: "workspace_list", WorkspacePage: page}, nil
	case "terminal_create":
		created, err := mgr.Create(msg.Rows, msg.Cols, msg.PWD)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"type": "terminal_created", "terminal_id": created.ID, "pwd": created.PWD, "workspace": created.Workspace,
		}, nil
	case "terminal_execute":
		return mgr.Execute(msg.TerminalID, msg.Command, msg.WaitMS)
	case "terminal_input":
		if len(msg.TerminalInput) > base64.StdEncoding.EncodedLen(terminal.MaxCommandBytes) {
			return nil, terminal.ErrInvalidInput
		}
		data, err := base64.StdEncoding.DecodeString(msg.TerminalInput)
		if err != nil {
			return nil, terminal.ErrInvalidInput
		}
		if err := mgr.Input(msg.TerminalID, data); err != nil {
			return nil, err
		}
		return map[string]any{"type": "terminal_input_accepted", "terminal_id": msg.TerminalID, "bytes_accepted": len(data)}, nil
	case "terminal_resize":
		if err := mgr.Resize(msg.TerminalID, msg.Rows, msg.Cols); err != nil {
			return nil, err
		}
		return map[string]any{"type": "terminal_resized", "terminal_id": msg.TerminalID}, nil
	case "terminal_read":
		return mgr.Read(msg.TerminalID, msg.Offset, msg.MaxBytes, msg.WaitMS)
	case "terminal_close", "terminal_delete":
		if err := mgr.Close(msg.TerminalID); err != nil {
			return nil, err
		}
		typ := "terminal_closed"
		if msg.Type == "terminal_delete" {
			typ = "terminal_deleted"
		}
		return map[string]any{"type": typ, "terminal_id": msg.TerminalID}, nil
	case "terminal_list":
		return map[string]any{"type": "terminal_list", "terminals": mgr.List(), "max_terminals": terminal.MaxTerminals}, nil
	default:
		return nil, errors.New("unknown terminal action")
	}
}
func (n *Node) handleTerminal(p *peer, msg Message) {
	result, err := n.terminalAction(msg)
	if err != nil {
		p.error(err)
		return
	}
	_ = p.send(result)
}
