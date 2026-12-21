package protocol

import "testing"

func TestTerminalInputBoundsAndDirections(t *testing.T) {
	for _, m := range []TerminalMessage{
		{Type: "input", Data: []byte("\x03")},
		{Type: "resize", Cols: 120, Rows: 40},
		{Type: "close"},
	} {
		if err := m.ValidateInput(); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []TerminalMessage{
		{Type: "output", Data: []byte("forged output")},
		{Type: "ready"},
		{Type: "input"},
		{Type: "input", Data: make([]byte, MaxTerminalInput+1)},
		{Type: "input", Data: []byte("a"), Rows: 1},
		{Type: "resize", Cols: 1000000, Rows: 30},
		{Type: "resize", Cols: 80, Rows: -1},
		{Type: "resize", Cols: 80, Rows: 30, Data: []byte("x")},
		{Type: "close", Data: []byte("secret")},
		{Type: "close", State: "completed"},
	} {
		if err := m.ValidateInput(); err == nil {
			t.Fatalf("accepted %+v", m)
		}
	}
}
