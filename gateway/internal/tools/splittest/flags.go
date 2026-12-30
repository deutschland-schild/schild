package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// argSource walks the command line flag by flag. It hands out the value of a
// flag, from "=" or from the next argument, and fails when the flag has none.
type argSource struct {
	args []string
	i    int
	// name, value and hasValue belong to the flag of the step in progress.
	name     string
	value    string
	hasValue bool
}

// step starts the next flag. It reports whether the command line holds one
// more: false at the end of the arguments.
func (s *argSource) step() (bool, error) {
	if s.i >= len(s.args) {
		return false, nil
	}
	a := s.args[s.i]
	if !strings.HasPrefix(a, "-") {
		return false, fmt.Errorf("unexpected argument %q: the package is given with -pkg", a)
	}
	s.name, s.value, s.hasValue = strings.Cut(strings.TrimLeft(a, "-"), "=")
	s.name = strings.TrimPrefix(s.name, "test.")
	return true, nil
}

// next is the value of the flag of the step in progress.
func (s *argSource) next() (string, error) {
	if s.hasValue {
		return s.value, nil
	}
	if s.i+1 >= len(s.args) {
		return "", fmt.Errorf("flag -%s needs a value", s.name)
	}
	s.i++
	return s.args[s.i], nil
}

// parseArgs reads the command line of splittest: its own flags and those of
// go test, which are passed on to the build and to the runs of the binary.
func parseArgs(args []string) (options, error) {
	o := options{procs: 4, batch: 32, pkg: "./internal/core/test", timeout: 10 * time.Minute}
	s := &argSource{args: args}
	for {
		has, err := s.step()
		if err != nil {
			return o, err
		}
		if !has {
			return o, nil
		}
		if err := o.parseFlag(s); err != nil {
			return o, err
		}
		s.i++
	}
}

// parseFlag applies the flag of the step in progress to o: a flag of
// splittest itself or one that is passed on to go test.
func (o *options) parseFlag(s *argSource) error {
	if done, err := o.parseToolFlag(s); done || err != nil {
		return err
	}
	return o.parseGoTestFlag(s)
}

// parseToolFlag applies one flag of splittest itself. It reports whether the
// flag was one: false leaves it for parseGoTestFlag.
func (o *options) parseToolFlag(s *argSource) (bool, error) {
	switch {
	case s.name == "procs":
		return true, o.parseProcs(s)
	case s.name == "batch":
		return true, o.parseBatch(s)
	case s.name == "only":
		return true, o.parseOnly(s)
	case s.name == "pkg":
		return true, o.parsePkg(s)
	case s.name == "timeout":
		return true, o.parseTimeout(s)
	case s.name == "run":
		return true, o.parseRun(s)
	case s.name == "v" && !s.hasValue:
		o.verbose = true
		return true, nil
	}
	return false, nil
}

func (o *options) parseProcs(s *argSource) error {
	v, err := s.next()
	if err != nil {
		return err
	}
	// testport keeps 16 blocks of ports for the processes of a
	// runner; one is for the parallel tests.
	o.procs, err = strconv.Atoi(v)
	if err != nil || o.procs < 1 || o.procs > 15 {
		return fmt.Errorf("-procs %q: want a number from 1 to 15", v)
	}
	return nil
}

func (o *options) parseBatch(s *argSource) error {
	v, err := s.next()
	if err != nil {
		return err
	}
	o.batch, err = strconv.Atoi(v)
	if err != nil || o.batch < 0 {
		return fmt.Errorf("-batch %q: want a number from 0", v)
	}
	return nil
}

func (o *options) parseOnly(s *argSource) error {
	v, err := s.next()
	if err != nil {
		return err
	}
	if v != "sequential" && v != "parallel" {
		return fmt.Errorf("-only %q: want sequential or parallel", v)
	}
	o.only = v
	return nil
}

func (o *options) parsePkg(s *argSource) error {
	v, err := s.next()
	if err != nil {
		return err
	}
	o.pkg = v
	return nil
}

func (o *options) parseTimeout(s *argSource) error {
	v, err := s.next()
	if err != nil {
		return err
	}
	o.timeout, err = time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("-timeout %q: %v", v, err)
	}
	return nil
}

func (o *options) parseRun(s *argSource) error {
	v, err := s.next()
	if err != nil {
		return err
	}
	o.runExpr = v
	return nil
}

// parseGoTestFlag passes a flag of go test on: to the build (-race, -tags)
// or to the test binary, as -test.x.
func (o *options) parseGoTestFlag(s *argSource) error {
	takesValue, isBuild := buildFlags[s.name]
	switch {
	case isBuild && !takesValue:
		o.build = append(o.build, s.args[s.i])
		return nil
	case isBuild:
		v, err := s.next()
		if err != nil {
			return err
		}
		o.build = append(o.build, "-"+s.name+"="+v)
		return nil
	case boolFlags[s.name] && !s.hasValue:
		o.run = append(o.run, "-test."+s.name)
		return nil
	}
	v, err := s.next()
	if err != nil {
		return err
	}
	o.run = append(o.run, "-test."+s.name+"="+v)
	return nil
}
