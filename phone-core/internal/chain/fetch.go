package chain

import (
	"errors"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
)

var (
	errSig    = errors.New("the device returned an unusable signature")
	errUnread = errors.New("the network node sent an unreadable answer")
)

// Unclear is an error after which nobody here can say whether the other side acted
// on what it was asked. After Send it means: the payment may well be on its way, so
// the same one may be sent again, and a new one must not take its place. Any other
// error of Send means that the network refused the payment or never saw it.
type Unclear struct{ Err error }

func (u *Unclear) Error() string { return u.Err.Error() }
func (u *Unclear) Unwrap() error { return u.Err }

func MaybeSent(err error) bool { var u *Unclear; return errors.As(err, &u) }

// unsure judges an answer other than success: a server that broke down in the middle
// may have passed the payment on, one that says no has not.
func unsure(status int, err error) error {
	if status >= 500 || status == http.StatusRequestTimeout || status/100 == 2 {
		return &Unclear{err}
	}
	return err
}

// vague does the same for a network whose own words say that it gave up waiting.
func vague(said string, err error) error {
	for _, w := range []string{"timeout", "timed out", "timed_out", "internal error", "unavailable", "not_enough_effective_connection", "no_connection"} {
		if strings.Contains(strings.ToLower(said), w) {
			return &Unclear{err}
		}
	}
	return err
}

// sent ends every Send. A network that has the payment already has not refused it.
func sent(id string, err error) (string, error) {
	if err != nil {
		low := strings.ToLower(err.Error())
		for _, w := range []string{"already known", "known transaction", "already imported", "already been processed", "alreadyprocessed", "already in", "already exist", "already accepted", "already handled", "duplicate"} {
			if strings.Contains(low, w) {
				return id, nil
			}
		}
	}
	return id, err
}

// fetch asks a server. It never follows one from https to an open connection, and
// tells a question that never left from one whose answer was lost.
func fetch(c *http.Client, r *http.Request, unreachable string) (*http.Response, error) {
	var left atomic.Bool
	r = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{WroteHeaders: func() { left.Store(true) }}))
	safe := *c
	safe.CheckRedirect = func(to *http.Request, via []*http.Request) error {
		if via[0].URL.Scheme == "https" && to.URL.Scheme != "https" || len(via) >= 5 {
			return errors.New("redirect refused")
		}
		return nil
	}
	res, err := safe.Do(r)
	switch {
	case err == nil:
		return res, nil
	case left.Load():
		return nil, &Unclear{errors.New(unreachable)}
	}
	return nil, errors.New(unreachable)
}
