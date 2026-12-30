package host_commands

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/deutschland-schild/schild/gateway/core/command_line"
)

// Operation is one thing a host command asks the running gateway for, with the messages that go
// there and back. The feature declares it once: its command calls it, its service answers it,
// and the core carries the messages without knowing them.
//
//	var lockOff = host_commands.Operation[lockOffRequest, lockOffAnswer]{Op: "access_remove", Audit: "lock off"}
//
// The fields of the messages have to be exported: encoding/json leaves out the others without
// an error. The message types themselves can be private.
type Operation[Req, Answer any] struct {
	// Op names the operation on the control path.
	Op string
	// Audit names an operation that changes something in the audit log, as it is typed:
	// "lock on" for `schild lock on`. Empty for one that only reads, and for one that
	// writes its entry by itself.
	Audit string
}

// ErrRefused means that the gateway answered no. The text of the error is its reason.
var ErrRefused = errors.New("control: refused")

// refusal is the reason of the gateway. It is ErrRefused.
type refusal string

func (r refusal) Error() string        { return string(r) }
func (r refusal) Is(target error) bool { return target == ErrRefused }

// errOtherVersion: after an update the command is the new one, and the gateway the old one
// until it restarts.
var errOtherVersion = errors.New("this command and the running schild are of different versions: restart schild and run the command again")

// Call asks the gateway of dataDir, in the name of the account that runs this command. The error
// is ErrUnavailable when no gateway answers, and ErrRefused when it answers no.
func (o Operation[Req, Answer]) Call(ctx context.Context, dataDir string, req Req) (Answer, error) {
	var answer Answer
	body, err := json.Marshal(req)
	if err != nil {
		return answer, err
	}
	resp, err := send(ctx, dataDir, Request{Op: o.Op, HostUser: command_line.Account(), Body: body})
	switch {
	case err != nil:
		return answer, err
	case !resp.OK:
		return answer, refusal(resp.Error)
	case len(resp.Body) == 0 || json.Unmarshal(resp.Body, &answer) != nil:
		return answer, errOtherVersion
	}
	return answer, nil
}

// AnsweredBy is the command of a module that answers the operation with handle. An error of
// handle is what the gateway refuses with, and the person at the command reads it.
func (o Operation[Req, Answer]) AnsweredBy(handle func(ctx context.Context, req Req) (Answer, error)) Command {
	return Command{Op: o.Op, Audit: o.Audit, Handler: func(ctx context.Context, r Request) Response {
		var req Req
		if len(r.Body) == 0 || json.Unmarshal(r.Body, &req) != nil {
			return Response{Error: errOtherVersion.Error()}
		}
		answer, err := handle(ctx, req)
		if err != nil {
			return Response{Error: err.Error()}
		}
		body, err := json.Marshal(answer)
		if err != nil {
			return Response{Error: err.Error()}
		}
		return Response{OK: true, Body: body}
	}}
}
