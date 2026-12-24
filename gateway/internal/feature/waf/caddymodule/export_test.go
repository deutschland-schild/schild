package caddymodule

import "github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"

// References are the configs that hold the rules of the gateway with st.
func References(st *store.Store) int {
	return wafStates.References(st)
}
