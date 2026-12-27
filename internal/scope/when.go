package scope

import (
	"errors"
	"time"
)

// Permission says who allowed the testing. The values match the database.
type Permission string

// The answers to "Who said you can test this?".
const (
	OwnLab       Permission = "own_lab"
	Training     Permission = "training"
	Client       Permission = "client"
	NoPermission Permission = "none"
)

// Terms are the conditions testing is allowed under.
type Terms struct {
	Permission Permission
	Expires    time.Time // the first moment it is no longer allowed. Zero means never
	Hours      *Hours    // nil means any time
}

// Hours are the times of the week when testing is allowed. When End is not
// after Start, the hours run past midnight and belong to the day they start.
type Hours struct {
	Days       DaySet
	Start, End time.Duration // since midnight, by the clock on the wall
	Location   *time.Location
}

// DaySet has one bit for each day, starting with Sunday.
type DaySet uint8

// Weekdays builds a DaySet.
func Weekdays(days ...time.Weekday) DaySet {
	var s DaySet
	for _, d := range days {
		s |= 1 << d
	}
	return s
}

// Has reports whether the day is in the set.
func (s DaySet) Has(d time.Weekday) bool { return s&(1<<d) != 0 }

// Check reports hours that make no sense.
func (h Hours) Check() error {
	const day = 24 * time.Hour
	switch {
	case h.Days == 0 || h.Days > 127:
		return errors.New("choose at least one day")
	case h.Location == nil:
		return errors.New("choose a time zone")
	case h.Start < 0 || h.Start >= day || h.End < 0 || h.End > day || h.Start == h.End:
		return errors.New("choose a start and an end time")
	}
	return nil
}

// Allowed reports whether anything that reaches a target may run now, and when
// that ends. A zero time means there is no end.
func (t Terms) Allowed(now time.Time) (until time.Time, err error) {
	switch t.Permission {
	case OwnLab, Training, Client:
	default:
		return time.Time{}, errors.New("nobody has given permission yet")
	}
	if !t.Expires.IsZero() && !now.Before(t.Expires) {
		return time.Time{}, errors.New("the last day of testing has passed")
	}
	if t.Hours != nil {
		if err := t.Hours.Check(); err != nil {
			return time.Time{}, err
		}
		var open bool
		if until, open = t.Hours.closes(now); !open {
			return time.Time{}, errors.New("this is outside the agreed testing hours")
		}
	}
	if !t.Expires.IsZero() && (until.IsZero() || t.Expires.Before(until)) {
		until = t.Expires
	}
	return until, nil
}

// closes returns when the current opening ends, joining openings that touch.
// Hours that never close return a zero time.
func (h Hours) closes(now time.Time) (time.Time, bool) {
	local := now.In(h.Location)
	end, open := now, false
	for i := -1; i <= 8; i++ {
		day := local.AddDate(0, 0, i)
		if !h.Days.Has(day.Weekday()) {
			continue
		}
		start, stop := h.at(day, h.Start), h.at(day, h.End)
		if h.End <= h.Start {
			stop = h.at(day.AddDate(0, 0, 1), h.End)
		}
		if !start.After(end) && stop.After(end) {
			end, open = stop, true
		}
	}
	if end.Sub(now) > 7*24*time.Hour {
		return time.Time{}, true
	}
	return end, open
}

func (h Hours) at(day time.Time, clock time.Duration) time.Time {
	y, m, d := day.Date()
	return time.Date(y, m, d, int(clock/time.Hour), int(clock%time.Hour/time.Minute), int(clock%time.Minute/time.Second), 0, h.Location)
}

// Opens says when testing may go on, if only the hours stand in the way now.
func (t Terms) Opens(now time.Time) (at time.Time, ok bool) {
	if _, err := t.Allowed(now); err == nil || t.Hours == nil || t.Hours.Check() != nil {
		return time.Time{}, false
	}
	local := now.In(t.Hours.Location)
	for i := range 9 {
		day := local.AddDate(0, 0, i)
		if at = t.Hours.at(day, t.Hours.Start); !t.Hours.Has(day) || !at.After(now) {
			continue
		}
		_, err := t.Allowed(at)
		return at, err == nil
	}
	return time.Time{}, false
}

// Has reports whether the hours open on this day.
func (h Hours) Has(day time.Time) bool { return h.Days.Has(day.Weekday()) }
