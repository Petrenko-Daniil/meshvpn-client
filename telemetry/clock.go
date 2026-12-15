package telemetry

import "time"

// Clock provides both UTC wall time and a monotonic elapsed reading so tests
// can deterministically drive both normal ticks and host sleep jumps.
type Clock interface {
	Now() time.Time
	Mono() time.Duration
}

// SystemClock uses the OS wall clock and Go's monotonic clock.
type SystemClock struct {
	start time.Time
}

// NewSystemClock returns a Clock backed by time.Now.
func NewSystemClock() *SystemClock {
	return &SystemClock{start: time.Now()}
}

// Now returns the current UTC wall-clock time (with monotonic reading stripped).
func (c *SystemClock) Now() time.Time {
	return time.Now().UTC().Round(0)
}

// Mono returns the monotonic duration elapsed since c was created. On Linux
// this uses CLOCK_MONOTONIC, which pauses across host suspend.
func (c *SystemClock) Mono() time.Duration {
	return time.Since(c.start)
}

// SleepDetector detects host suspend/resume by comparing wall-clock progression
// against monotonic-clock progression between consecutive ticks.
//
// A jump (wallDelta - monoDelta) strictly greater than 3*tick with wallDelta > 0
// indicates host sleep rather than a normal tick or CPU/GC pause (where wall
// and monotonic advance together).
type SleepDetector struct {
	tick     time.Duration
	hasPrev  bool
	prevWall time.Time
	prevMono time.Duration
}

// NewSleepDetector creates a SleepDetector for the given tick interval.
func NewSleepDetector(tick time.Duration) *SleepDetector {
	if tick <= 0 {
		tick = time.Second
	}
	return &SleepDetector{tick: tick}
}

// SleepEvent describes a detected host suspend/resume interval.
type SleepEvent struct {
	Start     time.Time
	End       time.Time
	Gap       time.Duration // wallDelta - monoDelta
	WallDelta time.Duration
	MonoDelta time.Duration
}

// Check evaluates a new (wall, mono) reading. It returns ok=true when a sleep
// jump (> 3*tick) was observed since the previous Check.
func (d *SleepDetector) Check(wall time.Time, mono time.Duration) (SleepEvent, bool) {
	wall = wall.UTC().Round(0)
	if !d.hasPrev {
		d.hasPrev = true
		d.prevWall = wall
		d.prevMono = mono
		return SleepEvent{}, false
	}
	prevWall, prevMono := d.prevWall, d.prevMono
	d.prevWall, d.prevMono = wall, mono

	wallDelta := wall.Sub(prevWall)
	monoDelta := mono - prevMono
	if wallDelta <= 0 {
		return SleepEvent{}, false
	}
	jump := wallDelta - monoDelta
	if jump <= 3*d.tick {
		return SleepEvent{}, false
	}
	return SleepEvent{
		Start:     prevWall,
		End:       wall,
		Gap:       jump,
		WallDelta: wallDelta,
		MonoDelta: monoDelta,
	}, true
}
