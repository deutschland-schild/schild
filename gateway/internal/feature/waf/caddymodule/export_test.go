package caddymodule

import "github.com/deutschland-schild/schild/gateway/internal/core/store"

// References are the configs that hold the rules of the gateway with st.
func References(st *store.Store) int {
	n, _ := opened.References(st)
	return n
}
