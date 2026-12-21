package protocol

import "errors"

const MaxTerminalInput = 64 << 10

// TerminalRequest always opens the guest account's login shell. The caller
// cannot choose an SSH endpoint, user, or host command.
type TerminalRequest struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

func (r TerminalRequest) Validate() error {
	if r.Cols < 2 || r.Cols > 500 || r.Rows < 1 || r.Rows > 300 {
		return errors.New("terminal dimensions must be 2..500 columns and 1..300 rows")
	}
	return nil
}

// TerminalMessage is a bounded stream message; byte data uses JSON base64.
// Clients send input/resize/close. Servers send ready/output/exit.
type TerminalMessage struct {
	Type     string `json:"type"`
	Data     []byte `json:"data,omitempty"`
	Cols     int    `json:"cols,omitempty"`
	Rows     int    `json:"rows,omitempty"`
	ExitCode int    `json:"exit_code"`
	State    string `json:"state,omitempty"`
	Error    string `json:"error,omitempty"`
}

func (m TerminalMessage) ValidateInput() error {
	if m.State != "" || m.Error != "" || m.ExitCode != 0 {
		return errors.New("unexpected terminal input fields")
	}
	switch m.Type {
	case "input":
		if len(m.Data) == 0 || len(m.Data) > MaxTerminalInput || m.Cols != 0 || m.Rows != 0 {
			return errors.New("invalid terminal input size or fields")
		}
	case "resize":
		if len(m.Data) != 0 {
			return errors.New("resize cannot contain input")
		}
		return (TerminalRequest{Cols: m.Cols, Rows: m.Rows}).Validate()
	case "close":
		if len(m.Data) != 0 || m.Cols != 0 || m.Rows != 0 {
			return errors.New("close cannot contain input")
		}
	default:
		return errors.New("unsupported terminal input type")
	}
	return nil
}
