// Package boundedregex limits the size of compiled expressions from rule files.
package boundedregex

import (
	"errors"
	"regexp"
	"regexp/syntax"
)

// Compile rejects excessive repetition before allocating the expanded program.
func Compile(pattern string) (*regexp.Regexp, error) {
	invalid := errors.New("invalid or oversized expression")
	tree, e := syntax.Parse(pattern, syntax.Perl)
	if e != nil {
		return nil, invalid
	}
	// Check expanded repetition cost before simplifying it into instructions.
	budget := 512
	var charge func(*syntax.Regexp, int) bool
	charge = func(n *syntax.Regexp, m int) bool {
		if n.Op == syntax.OpRepeat {
			m *= max(n.Min, n.Max, 1)
		}
		budget -= m * max(1, len(n.Rune))
		if budget < 0 {
			return false
		}
		for _, c := range n.Sub {
			if !charge(c, m) {
				return false
			}
		}
		return true
	}
	if !charge(tree, 1) {
		return nil, invalid
	}
	return regexp.Compile(pattern)
}
