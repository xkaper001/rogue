package ui

import "io"

// handover lets sudo have the terminal while the runner starts.
type handover struct {
	run func() error
	say func(io.Writer)
	out io.Writer
}

func (h *handover) SetStdin(io.Reader)    {}
func (h *handover) SetStdout(w io.Writer) { h.out = w }
func (h *handover) SetStderr(io.Writer)   {}
func (h *handover) Run() error {
	h.say(h.out)
	return h.run()
}
