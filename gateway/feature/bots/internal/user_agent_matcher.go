package internal

import (
	"bytes"
	"strings"

	"github.com/deutschland-schild/schild/contract/bots"
)

// userAgentMatcher finds every bot token and automation token in one pass over the
// lower-case user agent. Tokens are indexed by their first two bytes (a bitmap to skip most
// positions, then the candidates of the pair), so a position compares only the few tokens
// that start with its two bytes.
//
// The results are exactly those of contract/bots Catalogue.Match: the longest token wins,
// on equal length the one the loop of the contract meets first (catalogue order of bots,
// then the order of their ua_match tokens).
type userAgentMatcher struct {
	tokens     []userAgentToken
	firstBytes [1 << 16 / 64]uint64 // bitmap of the first two bytes of every token
	// candidates[candidatesFrom[p]:candidatesFrom[p+1]] are the indices of the tokens that
	// start with the pair of bytes p, in the order of tokens.
	candidatesFrom []uint32
	candidates     []uint16
}

type userAgentToken struct {
	text  []byte // lower case, at least 2 bytes (schema)
	bot   uint16 // bot id (index+1); 0 for an automation token
	order uint32 // position in the contract's loop
}

func newUserAgentMatcher(catalogue *bots.Catalogue) *userAgentMatcher {
	m := &userAgentMatcher{}
	order := uint32(0)
	for i := range catalogue.Bots {
		for _, t := range catalogue.Bots[i].UAMatch {
			m.tokens = append(m.tokens, userAgentToken{text: []byte(strings.Map(lowerASCII, t)), bot: uint16(i + 1), order: order})
			order++
		}
	}
	for _, t := range catalogue.AutomationTokens {
		m.tokens = append(m.tokens, userAgentToken{text: []byte(strings.Map(lowerASCII, t)), order: order})
		order++
	}
	if len(m.tokens) > 1<<16 {
		panic("bots: too many tokens")
	}
	m.candidatesFrom = make([]uint32, 1<<16+1)
	for _, t := range m.tokens {
		m.candidatesFrom[firstBytesOf(t.text[0], t.text[1])+1]++
	}
	for p := 1; p < len(m.candidatesFrom); p++ {
		m.candidatesFrom[p] += m.candidatesFrom[p-1]
	}
	m.candidates = make([]uint16, len(m.tokens))
	fill := append([]uint32(nil), m.candidatesFrom[:1<<16]...)
	for i, t := range m.tokens {
		p := firstBytesOf(t.text[0], t.text[1])
		m.candidates[fill[p]] = uint16(i)
		fill[p]++
		m.firstBytes[p/64] |= 1 << (p % 64)
	}
	return m
}

func firstBytesOf(a, b byte) uint16 { return uint16(a)<<8 | uint16(b) }

// lowerASCII changes ASCII letters only, as the contract does.
func lowerASCII(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + 'a' - 'A'
	}
	return r
}

// scan returns the bot of the best token (0: none) and whether an automation token occurs.
// userAgent is in lower case.
func (m *userAgentMatcher) scan(userAgent []byte) (id uint16, automated bool) {
	bestLen, bestOrder := 0, uint32(1<<32-1)
	for i := 0; i+1 < len(userAgent); i++ {
		pair := firstBytesOf(userAgent[i], userAgent[i+1])
		if m.firstBytes[pair/64]&(1<<(pair%64)) == 0 {
			continue
		}
		rest := userAgent[i:]
		for _, candidate := range m.candidates[m.candidatesFrom[pair]:m.candidatesFrom[pair+1]] {
			token := &m.tokens[candidate]
			length := len(token.text)
			if length > len(rest) || !bytes.Equal(rest[2:length], token.text[2:]) {
				continue
			}
			if token.bot == 0 {
				automated = true
				continue
			}
			if length > bestLen || length == bestLen && token.order < bestOrder {
				id, bestLen, bestOrder = token.bot, length, token.order
			}
		}
	}
	return id, automated
}
