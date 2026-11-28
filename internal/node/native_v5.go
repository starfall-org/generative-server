package node

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"

	"github.com/starfall-org/generative-server/internal/rpc"
	"github.com/starfall-org/generative-server/internal/terminal"
)

type nativeReceipt struct {
	hash  [32]byte
	reply rpc.Reply
	ready chan struct{}
}

func (n *Node) nativeRPC(owner string, req rpc.Request) rpc.Reply {
	fail := func(code, message string) rpc.Reply {
		return rpc.Reply{ID: req.ID, Error: &rpc.Error{Code: code, Message: message}}
	}
	terminalOp := req.Op == "workspace.list" || strings.HasPrefix(req.Op, "terminal.")
	if (terminalOp && n.Terminals == nil) || (strings.HasPrefix(req.Op, "agent.") && n.Agents == nil) {
		return fail("forbidden", "Native capability is disabled")
	}
	var msg Message
	if len(req.Data) > 0 && json.Unmarshal(req.Data, &msg) != nil {
		return fail("invalid_request", "Invalid native request")
	}
	msg.Type = strings.Replace(req.Op, ".", "_", 1)
	switch msg.Type {
	case "workspace_list", "terminal_create", "terminal_execute", "terminal_input", "terminal_resize", "terminal_read", "terminal_close", "terminal_delete", "terminal_list",
		"agent_open", "agent_send", "agent_steer", "agent_respond", "agent_interrupt", "agent_events", "agent_status", "agent_list", "agent_close":
	default:
		return fail("unsupported_feature", "Operation not implemented")
	}
	execute := func() rpc.Reply {
		var data any
		var err error
		if terminalOp {
			data, err = n.terminalAction(msg)
		} else {
			data, err = n.agentAction(msg)
		}
		switch {
		case errors.Is(err, terminal.ErrInvalidID), errors.Is(err, terminal.ErrInvalidInput), errors.Is(err, terminal.ErrInvalidSize):
			return fail("invalid_request", err.Error())
		case errors.Is(err, terminal.ErrNotFound):
			return fail("not_found", err.Error())
		case errors.Is(err, terminal.ErrInputFull):
			return rpc.Reply{ID: req.ID, Error: &rpc.Error{Code: "resource_exhausted", Message: err.Error(), Retryable: true}}
		case err != nil:
			return fail("operation_failed", "Native operation failed")
		}
		return rpc.Reply{ID: req.ID, OK: true, Data: data}
	}
	// Reads and high-frequency terminal I/O do not use the receipt table.
	// In particular, clients must not replay keystrokes after a lost reply.
	switch msg.Type {
	case "workspace_list", "terminal_read", "terminal_list", "terminal_input", "terminal_resize", "agent_events", "agent_status", "agent_list":
		if !n.paired(owner) {
			return fail("unauthorized", "Authentication required")
		}
		return execute()
	}
	raw, _ := json.Marshal(req)
	hash := sha256.Sum256(raw)
	key := owner + "\x00" + req.ID
	n.mu.Lock()
	if _, ok := n.pairs[owner]; !ok {
		n.mu.Unlock()
		return fail("unauthorized", "Authentication required")
	}

	if old := n.nativeReceipts[key]; old != nil {
		if old.hash != hash {
			n.mu.Unlock()
			return fail("idempotency_conflict", "Request ID was already used")
		}
		ready := old.ready
		n.mu.Unlock()
		<-ready
		return old.reply
	}
	if len(n.nativeReceipts) >= 1024 {
		n.mu.Unlock()
		return fail("resource_exhausted", "Too many requests")
	}
	receipt := &nativeReceipt{hash: hash, ready: make(chan struct{})}
	n.nativeReceipts[key] = receipt
	n.mu.Unlock()
	reply := execute()
	n.mu.Lock()
	receipt.reply = reply
	close(receipt.ready)
	n.mu.Unlock()
	return reply
}
